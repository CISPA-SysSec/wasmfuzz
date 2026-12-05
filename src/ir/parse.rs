use crate::{HashMap, HashSet};
use bitvec::prelude::*;
use std::fmt;

use wasmparser::{
    BinaryReaderError, CompositeInnerType, KnownCustom, Naming, Operator, Parser, Payload, ValType,
};

use super::parse_cfg::{FuncCFG, StackEntry};
use super::{InsnIdx, Value};
use crate::ir::heuristics::recognize_libfunc;

use super::ControlInstruction;
use super::WFOperator;
use super::heuristics::Libfunc;
use super::operators::{op_to_const, translate_operator};

pub(crate) struct FuncSpec {
    pub locals: Vec<wasmparser::ValType>,
    pub operators: Vec<WFOperator>,
    pub basic_block_starts: Vec<InsnIdx>,
    pub operator_basic_block: Vec<InsnIdx>,
    pub critical_insn_edges: HashSet<(InsnIdx, InsnIdx)>,
    pub is_bb_start: BitVec,
    pub ty: wasmparser::FuncType,
    pub idx: u32,
    #[expect(unused)]
    pub idx_in_code_section: u32,
    pub symbol: String,
    pub _symbol: Option<String>,
    pub is_stub: bool,
    pub known_libfunc: Option<Libfunc>,
    // map WFOperators to wasm source file byte locations
    pub operators_wasm_bin_offset_base: usize,
    pub operator_offset_rel: Vec<u32>,
}

/// Identity of a parsed module, for caches that would otherwise have to key on
/// something as fragile as "the last `ModuleSpec` this thread was handed".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ModuleId(u64);

impl ModuleId {
    fn next() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

pub(crate) struct TagSpec {
    // signature (parameters) of the tag
    pub ty_idx: u32,
    // Tags are told apart by this at runtime: the index of the tag, or of the
    // first import of the same tag.
    pub id: u32,
}

pub(crate) struct ModuleSpec {
    pub id: ModuleId,
    pub filename: String,
    pub wasm_binary: Vec<u8>,
    types: Vec<wasmparser::FuncType>,
    func_tyidxs: Vec<u32>,
    pub exported_funcs: HashMap<String, u32>,
    pub functions: Vec<FuncSpec>,
    pub memory_initializers: Vec<(Vec<u8>, usize)>,
    // declared table sizes (module-defined tables only), one per table index
    pub func_table_sizes: Vec<u32>,
    // active element segments: (table_index, offset, func_indices)
    pub func_table_inits: Vec<(u32, usize, Vec<u32>)>,
    pub globals: Vec<Value>,
    // exception tags
    pub tags: Vec<TagSpec>,
    pub initial_mem_pages: usize,
    // module-declared memory max in pages; memory.grow past this returns -1
    pub initial_mem_pages_max: Option<u32>,
    pub start_func: Option<u32>,
}

impl fmt::Debug for ModuleSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleSpec")
            .field("filename", &self.filename)
            .finish_non_exhaustive()
    }
}

impl ModuleSpec {
    fn parse_types(module_binary: &[u8]) -> Result<Vec<wasmparser::FuncType>, BinaryReaderError> {
        Parser::new(0)
            .parse_all(module_binary)
            .try_fold(Vec::new(), |mut acc, el| {
                if let Payload::TypeSection(types) = el? {
                    for rec_group in types {
                        for type_ in rec_group?.types() {
                            match &type_.composite_type.inner {
                                CompositeInnerType::Func(func_ty) => acc.push(func_ty.clone()),
                                _ => unimplemented!(),
                            }
                        }
                    }
                };
                Ok(acc)
            })
    }

    fn parse_func_tyidxs(module_binary: &[u8]) -> Result<Vec<u32>, BinaryReaderError> {
        Parser::new(0)
            .parse_all(module_binary)
            .try_fold(Vec::new(), |mut acc, el| {
                if let Payload::FunctionSection(functions) = el? {
                    for function in functions {
                        acc.push(function?);
                    }
                }
                Ok(acc)
            })
    }

    // Imported tags come first in the index space. Modules are never linked
    // against each other, so an imported tag is just one more distinct tag,
    // unless the same tag is imported twice.
    fn parse_tags(module_binary: &[u8]) -> Result<Vec<TagSpec>, BinaryReaderError> {
        let mut imported: HashMap<(&str, &str), u32> = HashMap::default();
        Parser::new(0)
            .parse_all(module_binary)
            .try_fold(Vec::new(), |mut acc, el| {
                match el? {
                    Payload::ImportSection(imports) => {
                        for import in imports.into_imports() {
                            let import = import?;
                            if let wasmparser::TypeRef::Tag(tag) = import.ty {
                                let id = *imported
                                    .entry((import.module, import.name))
                                    .or_insert(acc.len() as u32);
                                acc.push(TagSpec {
                                    ty_idx: tag.func_type_idx,
                                    id,
                                });
                            }
                        }
                    }
                    Payload::TagSection(tags) => {
                        for tag in tags {
                            acc.push(TagSpec {
                                ty_idx: tag?.func_type_idx,
                                id: acc.len() as u32,
                            });
                        }
                    }
                    _ => {}
                }
                Ok(acc)
            })
    }

    fn parse_func_names(module_binary: &[u8]) -> Result<HashMap<u32, String>, BinaryReaderError> {
        Parser::new(0)
            .parse_all(module_binary)
            .try_fold(HashMap::default(), |mut acc, el| {
                if let Payload::CustomSection(reader) = el? {
                    let KnownCustom::Name(result) = reader.as_known() else {
                        return Ok(acc);
                    };
                    for el in result.into_iter().flatten() {
                        if let wasmparser::Name::Function(names) = el {
                            for name in names.into_iter() {
                                let Naming { index, name } = name.unwrap();
                                let name = rustc_demangle::demangle(name).to_string();
                                assert!(!acc.contains_key(&index));
                                acc.insert(index, name);
                            }
                        }
                    }
                }
                Ok(acc)
            })
    }

    fn parse_import_names(module_binary: &[u8]) -> Result<Vec<String>, BinaryReaderError> {
        Parser::new(0)
            .parse_all(module_binary)
            .try_fold(Vec::new(), |mut acc, el| {
                if let Payload::ImportSection(imports) = el? {
                    for import in imports.into_imports() {
                        let import = import?;
                        if matches!(import.ty, wasmparser::TypeRef::Func(_)) {
                            acc.push(format!("{}::{}", import.module, import.name));
                        }
                    }
                }
                Ok(acc)
            })
    }

    fn parse_import_tyidxs(module_binary: &[u8]) -> Result<Vec<u32>, BinaryReaderError> {
        Parser::new(0)
            .parse_all(module_binary)
            .try_fold(Vec::new(), |mut acc, el| {
                if let Payload::ImportSection(imports) = el? {
                    for import in imports.into_imports() {
                        let import = import?;
                        match import.ty {
                            wasmparser::TypeRef::Func(tyidx) => acc.push(tyidx),
                            // see parse_tags
                            wasmparser::TypeRef::Tag(_) => {}
                            _ => unimplemented!(),
                        }
                    }
                }
                Ok(acc)
            })
    }

    fn parse_func(
        spec: &Self,
        idx_in_code_section: u32,
        func_names: &HashMap<u32, String>,
        body: wasmparser::FunctionBody,
    ) -> Result<FuncSpec, BinaryReaderError> {
        let idx = spec.functions.len() as u32;
        let cfg = FuncCFG::parse_func(body.clone(), idx, func_names.get(&idx).map(|x| x.as_str()))?;
        let mut func = FuncSpec {
            locals: Vec::new(),
            operators: Vec::new(),
            ty: spec.types[spec.func_tyidxs[idx as usize] as usize].clone(),
            idx,
            idx_in_code_section,
            symbol: func_names
                .get(&idx)
                .map(|name| format!("_{idx:>03}_{name}"))
                .unwrap_or_else(|| format!("_{idx:>03}")),
            _symbol: func_names.get(&idx).cloned(),
            is_stub: false,
            known_libfunc: None,
            basic_block_starts: cfg.bb_starts,
            operator_basic_block: Vec::new(),
            is_bb_start: BitVec::new(),
            critical_insn_edges: cfg.critical_insn_edges,
            operators_wasm_bin_offset_base: body
                .get_operators_reader()
                .unwrap()
                .original_position()
                .saturating_sub(3) as usize, // this matches up with debug info
            operator_offset_rel: Vec::new(),
        };
        for elem in body.get_locals_reader()? {
            let (count, ty) = elem?;
            for _ in 0..count {
                func.locals.push(ty);
            }
        }

        /*
        let end_ip = func
            .basic_block_starts
            .pop()
            .expect("remove function terminator bb");
        if end_ip.0 == 1 {
            func.basic_block_starts.remove(0);
            assert!(func.basic_block_starts.is_empty());
        }
        */
        let block_ty = |block_ty: &wasmparser::BlockType| match block_ty {
            wasmparser::BlockType::FuncType(idx) => spec.types[*idx as usize].clone(),
            wasmparser::BlockType::Empty => wasmparser::FuncType::new([], []),
            wasmparser::BlockType::Type(ty) => wasmparser::FuncType::new(
                [],
                match ty {
                    ValType::I32 | ValType::I64 | ValType::F32 | ValType::F64 => [*ty],
                    ValType::Ref(ty) if super::is_exn_ref(ty) => [ValType::Ref(*ty)],
                    _ => unreachable!(),
                },
            ),
        };
        // Resolves a branch label to (CFG successor, JIT block target, label types).
        // Branches to a block carry the block's results, branches to a loop
        // carry the loop's params.
        let branch_label = |entry: &StackEntry| match *entry {
            StackEntry::Block(source) => {
                let end = cfg.block_ends[&source];
                let ty = block_ty(&cfg.source_tys[&source]);
                (
                    end.inc(),
                    end,
                    wasmparser::FuncType::new(ty.results().iter().cloned(), []),
                )
            }
            StackEntry::Loop(source) => {
                let ty = block_ty(&cfg.source_tys[&source]);
                (
                    source,
                    source,
                    wasmparser::FuncType::new(ty.params().iter().cloned(), []),
                )
            }
            _ => unreachable!(),
        };
        let mut current_bb = InsnIdx(0);
        for (ip, el) in body
            .get_operators_reader()?
            .into_iter_with_offsets()
            .enumerate()
        {
            let ip = InsnIdx(ip as u32);
            let (op, src_byte_pos) = el?;
            // eprintln!("{} | {:?}", func.symbol, op);
            let wfop = match op {
                Operator::If { blockty } => WFOperator::Control(ControlInstruction::If {
                    ty: block_ty(&blockty),
                    else_operator_index: cfg.if_elses.get(&ip).cloned(),
                    end_operator_index: cfg.if_ends[&ip],
                }),
                Operator::Br { .. } | Operator::BrIf { .. } => {
                    let entry = if let Some(&block) = cfg.br_blocks.get(&ip) {
                        StackEntry::Block(block)
                    } else {
                        StackEntry::Loop(cfg.br_loops[&ip])
                    };
                    let (cfg_target, block_target, target_params) = branch_label(&entry);
                    match op {
                        Operator::Br { relative_depth: _ } => {
                            WFOperator::Control(ControlInstruction::Br {
                                cfg_target,
                                block_target,
                                target_params,
                                // relative_depth,
                            })
                        }
                        Operator::BrIf { relative_depth: _ } => {
                            WFOperator::Control(ControlInstruction::BrIf {
                                cfg_target,
                                block_target,
                                target_params,
                                // relative_depth,
                            })
                        }
                        _ => unreachable!(),
                    }
                }
                Operator::BrTable { .. } => {
                    let labels = cfg.br_table_insns.get(&ip).unwrap();
                    let (mut targets, mut block_targets): (Vec<_>, Vec<_>) = labels
                        .iter()
                        .map(|e| {
                            let (cfg_target, block_target, _) = branch_label(e);
                            (cfg_target, block_target)
                        })
                        .unzip();
                    // all labels of a br_table have the same arity
                    let (_, _, target_params) = branch_label(labels.last().unwrap());
                    let default = targets.pop().unwrap();
                    let block_default = block_targets.pop().unwrap();
                    WFOperator::Control(ControlInstruction::BrTable {
                        targets,
                        default,
                        block_targets,
                        block_default,
                        target_params,
                    })
                }
                Operator::Loop { blockty } => WFOperator::Control(ControlInstruction::Loop {
                    ty: block_ty(&blockty),
                }),
                Operator::Block { blockty } => WFOperator::Control(ControlInstruction::Block {
                    ty: block_ty(&blockty),
                }),
                Operator::Return => WFOperator::Control(ControlInstruction::Return),
                Operator::TryTable { try_table } => {
                    let catches = try_table
                        .catches
                        .iter()
                        .zip(&cfg.try_table_labels[&ip])
                        .map(|(c, label)| {
                            let (cfg_target, block_target, _) = branch_label(label);
                            let (tag_index, with_ref) = match *c {
                                wasmparser::Catch::One { tag, .. } => (Some(tag), false),
                                wasmparser::Catch::OneRef { tag, .. } => (Some(tag), true),
                                wasmparser::Catch::All { .. } => (None, false),
                                wasmparser::Catch::AllRef { .. } => (None, true),
                            };
                            let payload = tag_index
                                .map(|tag| spec.tag_type(tag).params().to_vec())
                                .unwrap_or_default();
                            super::operators::CatchClause {
                                tag_id: tag_index.map(|tag| spec.tags[tag as usize].id),
                                with_ref,
                                payload,
                                cfg_target,
                                block_target,
                            }
                        })
                        .collect();
                    WFOperator::Control(ControlInstruction::TryTable {
                        ty: block_ty(&try_table.ty),
                        end_operator_index: cfg.block_ends[&ip],
                        catches,
                    })
                }
                Operator::Throw { tag_index } => WFOperator::Control(ControlInstruction::Throw {
                    tag_id: spec.tags[tag_index as usize].id,
                    tag_ty: spec.tag_type(tag_index).clone(),
                }),
                Operator::ThrowRef => WFOperator::Control(ControlInstruction::ThrowRef),
                Operator::End => {
                    if ip == cfg.end_idx {
                        continue;
                    }
                    let block_ty = block_ty(&cfg.end_tys[&ip]);
                    let starts_new_block = !cfg.block_starts.contains(&ip.inc());
                    WFOperator::Control(ControlInstruction::End {
                        block_ty,
                        starts_new_block,
                    })
                }
                Operator::Nop => WFOperator::Control(ControlInstruction::Nop),
                Operator::Unreachable => WFOperator::Control(ControlInstruction::Unreachable),
                Operator::Else => WFOperator::Control(ControlInstruction::Else {
                    if_operator_index: cfg.else_ifs[&ip],
                    end_operator_index: cfg.if_ends[&cfg.else_ifs[&ip]],
                    target_params: cfg
                        .end_tys
                        .get(&cfg.if_ends[&cfg.else_ifs[&ip]])
                        .map(|ty| {
                            wasmparser::FuncType::new(block_ty(ty).results().iter().cloned(), [])
                        })
                        .unwrap_or_else(|| wasmparser::FuncType::new([], [])),
                }),
                Operator::Call { function_index } => {
                    let ty_index = spec.func_tyidxs[function_index as usize];
                    let function_ty = spec.types[ty_index as usize].clone();
                    WFOperator::Control(ControlInstruction::Call {
                        function_index,
                        function_ty,
                    })
                }
                Operator::CallIndirect {
                    type_index,
                    table_index,
                } => {
                    let function_ty = spec.types[type_index as usize].clone();
                    WFOperator::Control(ControlInstruction::CallIndirect {
                        function_ty,
                        table_index,
                    })
                }
                _ => translate_operator(op),
            };

            func.operators.push(wfop);
            func.operator_offset_rel.push(
                (src_byte_pos as usize - func.operators_wasm_bin_offset_base)
                    .try_into()
                    .unwrap(),
            );
            func.is_bb_start.push(func.basic_block_starts.binary_search(&ip).is_ok());
            if func.is_bb_start[ip.i()] {
                current_bb = ip;
            }
            func.operator_basic_block.push(current_bb);
        }
        func.known_libfunc = recognize_libfunc(&func);
        Ok(func)
    }

    pub(crate) fn parse(filename: &str, module_binary: &[u8]) -> Result<Self, BinaryReaderError> {
        tracy_full::zone!("ModuleSpec::parse");
        let func_names = Self::parse_func_names(module_binary)?;

        let mut func_tyidxs = Self::parse_import_tyidxs(module_binary)?;
        func_tyidxs.extend(Self::parse_func_tyidxs(module_binary)?);

        let types = Self::parse_types(module_binary)?;
        let tags = Self::parse_tags(module_binary)?;

        let import_funcs = Self::parse_import_names(module_binary)?
            .into_iter()
            .zip(Self::parse_import_tyidxs(module_binary)?)
            .enumerate()
            .map(|(idx, (name, tyidx))| {
                make_import_stub(idx as u32, name, types[tyidx as usize].clone())
            })
            .collect::<Vec<_>>();

        let mut spec = Self {
            id: ModuleId::next(),
            filename: filename.into(),
            wasm_binary: module_binary.to_vec(),
            types,
            func_tyidxs,
            exported_funcs: HashMap::default(),
            functions: import_funcs, // will be extended later
            initial_mem_pages: 0,
            initial_mem_pages_max: None,
            memory_initializers: Vec::new(),
            func_table_sizes: Vec::new(),
            func_table_inits: Vec::new(),
            globals: Vec::new(),
            tags,
            start_func: None,
        };

        let mut idx_in_code_section = 0;
        for payload in Parser::new(0).parse_all(module_binary) {
            match payload? {
                Payload::Version { .. } => {}
                Payload::End(_) => {}
                Payload::TypeSection(_) | Payload::FunctionSection(_) => { /* handled in scan 1 */ }
                Payload::CodeSectionStart { .. } => {}
                Payload::CodeSectionEntry(body) => {
                    let func = Self::parse_func(&spec, idx_in_code_section, &func_names, body)?;
                    spec.functions.push(func);
                    idx_in_code_section += 1;
                }
                Payload::CustomSection { .. } => {}
                Payload::DataCountSection { .. } => {}
                Payload::DataSection(datas) => {
                    for data in datas {
                        let data = data?;
                        match data.kind {
                            wasmparser::DataKind::Active {
                                memory_index,
                                offset_expr,
                            } => {
                                assert_eq!(memory_index, 0);
                                let mut ops = offset_expr.get_operators_reader();
                                let expr = ops.read()?;
                                assert!(matches!(ops.read()?, Operator::End));
                                let offset = op_to_const(expr);
                                spec.memory_initializers
                                    .push((data.data.to_vec(), offset.as_i32() as usize));
                            }
                            wasmparser::DataKind::Passive => panic!(),
                        }
                    }
                }
                Payload::ElementSection(_elements) => {
                    for el in _elements {
                        let el = el?;
                        let mut funcs = Vec::new();
                        match el.items {
                            wasmparser::ElementItems::Functions(reader) => {
                                for func_index in reader.into_iter() {
                                    funcs.push(func_index?);
                                }
                            }
                            wasmparser::ElementItems::Expressions(_ty, reader) => {
                                for expr in reader.into_iter() {
                                    let mut r = expr?.get_operators_reader();
                                    match r.read()? {
                                        Operator::RefFunc { function_index } => {
                                            funcs.push(function_index)
                                        }
                                        // ref.null: u32::MAX sentinel, calling it traps
                                        Operator::RefNull { .. } => funcs.push(u32::MAX),
                                        other => unimplemented!("elem expr item: {other:?}"),
                                    }
                                    assert!(matches!(r.read()?, Operator::End));
                                }
                            }
                        }
                        match el.kind {
                            wasmparser::ElementKind::Active {
                                table_index,
                                offset_expr,
                            } => {
                                let table_index = table_index.unwrap_or(0);
                                let mut r = offset_expr.get_operators_reader();
                                let val = op_to_const(r.read()?);
                                assert!(matches!(r.read()?, wasmparser::Operator::End));
                                let offset = val.as_i32() as usize;
                                spec.func_table_inits.push((table_index, offset, funcs));
                            }
                            // passive/declared segments need table.init (unimplemented)
                            wasmparser::ElementKind::Declared => {}
                            wasmparser::ElementKind::Passive => {}
                        }
                    }
                }
                Payload::ExportSection(exports) => {
                    for export in exports {
                        let export = export?;
                        if export.kind == wasmparser::ExternalKind::Func {
                            spec.exported_funcs
                                .insert(export.name.to_owned(), export.index);
                        }
                    }
                }
                Payload::GlobalSection(globals) => {
                    for global in globals {
                        let global = global?;
                        let mut r = global.init_expr.get_operators_reader();
                        let val = op_to_const(r.read()?);
                        assert!(matches!(r.read()?, wasmparser::Operator::End));
                        spec.globals.push(val);
                    }
                }
                Payload::ImportSection(_) => {}
                Payload::TagSection(_) => { /* handled in scan 1 */ }
                Payload::TableSection(tables) => {
                    for table in tables {
                        let table = table?;
                        spec.func_table_sizes.push(table.ty.initial as u32);
                    }
                }
                Payload::MemorySection(memories) => {
                    for memory in memories {
                        let memory = memory?;
                        spec.initial_mem_pages = memory.initial as usize;
                        // only a single memory is modelled: last one wins
                        spec.initial_mem_pages_max = memory.maximum.map(|m| m as u32);
                    }
                }
                Payload::StartSection { func, .. } => {
                    spec.start_func = Some(func);
                }
                payload => {
                    unimplemented!("{:?}", payload);
                }
            }
        }
        Ok(spec)
    }

    pub(crate) fn tag_type(&self, tag_idx: u32) -> &wasmparser::FuncType {
        &self.types[self.tags[tag_idx as usize].ty_idx as usize]
    }

    // Does this module use exception handling? If not, no call site pays for
    // the pending-exception check.
    pub(crate) fn uses_exceptions(&self) -> bool {
        !self.tags.is_empty()
    }

    // Can an exnref leave the frame that captured it? Then a captured
    // exception may still be referenced after that frame has unwound.
    pub(crate) fn exnref_escapes(&self) -> bool {
        // (block types may mention exnref, those stay within their frame)
        let tag_tys = self.tags.iter().map(|tag| tag.ty_idx);
        let mut func_and_tag_tys = self.func_tyidxs.iter().copied().chain(tag_tys);
        func_and_tag_tys.any(|idx| {
            let ty = &self.types[idx as usize];
            let mut tys = ty.params().iter().chain(ty.results());
            tys.any(|ty| matches!(ty, ValType::Ref(_)))
        })
    }

    pub(crate) fn func_type(&self, func_idx: u32) -> &wasmparser::FuncType {
        &self.types[self.func_tyidxs[func_idx as usize] as usize]
    }

    // structural signature id: index of the first matching type-section entry.
    // call_indirect compares the call site against the slot's id; u32::MAX is
    // the uninitialized-slot sentinel and never a real id.
    pub(crate) fn canonical_type_id(&self, ty: &wasmparser::FuncType) -> u32 {
        self.types
            .iter()
            .position(|t| t == ty)
            .map(|i| i as u32)
            .unwrap_or(u32::MAX - 1)
    }

    pub(crate) fn format_location(&self, loc: crate::ir::Location) -> String {
        format!(
            "{}+{}",
            self.functions[loc.function as usize].symbol, loc.index
        )
    }
}

pub(crate) fn make_import_stub(idx: u32, name: String, ty: wasmparser::FuncType) -> FuncSpec {
    use crate::ir::VariableInstruction;
    use WFOperator as WFOp;
    // stub for arbitrary imports, replace ::Builtin call later for stubbed ones
    let mut ops = Vec::new();
    for idx in 0..ty.params().len() as u32 {
        ops.push(WFOp::Variable(VariableInstruction::LocalGet(idx)));
    }
    ops.push(WFOp::Builtin {
        name: name.clone(),
        ty: ty.clone(),
    });

    let mut fspec = FuncSpec {
        _symbol: Some(name.clone()),
        symbol: format!("_{idx}_{name}"),
        locals: Vec::new(),
        ty,
        idx,
        idx_in_code_section: u32::MAX,
        is_stub: true,
        known_libfunc: None,
        basic_block_starts: vec![InsnIdx(0)],
        operator_basic_block: Vec::new(),
        is_bb_start: BitVec::new(),
        critical_insn_edges: HashSet::default(),
        operators_wasm_bin_offset_base: 0,
        operator_offset_rel: vec![0; ops.len()],
        operators: ops,
    };
    fspec.operator_basic_block = vec![InsnIdx(0); fspec.operators.len()];
    fspec.is_bb_start = BitVec::repeat(false, fspec.operators.len());
    fspec.is_bb_start.set(0, true);
    fspec
}
