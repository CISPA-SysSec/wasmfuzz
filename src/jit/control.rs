use crate::instrumentation::FuncIdx;
use crate::ir::WFOperator;
use crate::{AbortCode, ir::ControlInstruction};

use super::FuncTranslator;
use super::concolic::{
    translate_concolic_push_path_constraint_eq, translate_concolic_push_path_constraint_nz,
};
use super::util::{values_to_blockargs, wasm2tys};
use super::vmcontext::{EXN_MAX_ARGS, VMContext};
use codegen::ir::SigRef;
use cranelift::codegen::ir;
use cranelift::prelude::types::*;
use cranelift::prelude::*;

fn params_augument_concolic(params: &mut Vec<Value>, state: &mut FuncTranslator) {
    if state.options.is_concolic() {
        let symvals = params
            .iter()
            .map(|val| state.get_concolic(val))
            .collect::<Vec<_>>();
        params.extend_from_slice(&symvals);
    }
}

pub(crate) fn translate_control<'a, 'b, 's>(
    op: &ControlInstruction,
    state: &'a mut FuncTranslator<'b, 's>,
    bcx: &mut FunctionBuilder,
) where
    'b: 'a,
{
    match op {
        ControlInstruction::Nop => {
            if !state.dead(bcx) {
                bcx.ins().nop();
            }
        }

        ControlInstruction::Unreachable => {
            if !state.dead(bcx) {
                bcx.ins()
                    .trap(state.trap_abort(AbortCode::UnreachableReached));
                state.mark_dead(bcx);
            }
        }

        ControlInstruction::End {
            block_ty,
            starts_new_block,
        } => {
            let tys = wasm2tys(block_ty.results());
            let block = state.block(state.ip, bcx);
            if state.try_scopes.last().is_some_and(|(end, _)| *end == state.ip) {
                state.try_scopes.pop();
            }
            if state.dead(bcx) {
                // handle unreachable ends with value-returning blocks:
                // loop i32
                //   br 0
                state.pop_control_frame();
            } else {
                let mut params = state.popn(&tys, bcx);
                state.pop_control_frame();
                params_augument_concolic(&mut params, state);
                // Branches out of the wasm block also join at `block`, so the
                // fallthrough edge has to be recorded before the jump.
                let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, state.ip.inc());
                state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
                bcx.ins().jump(block, &values_to_blockargs(&params));
                state.mark_dead(bcx);
            }

            let mut block_return_values = Vec::new();
            for ty in block_ty.results() {
                let param = bcx.append_block_param(block, super::wasm2ty(ty));
                block_return_values.push(param);
            }

            if state.options.is_concolic() {
                for (param, ty) in block_return_values.iter().zip(&tys) {
                    let param_symex = bcx.append_block_param(block, types::I32);
                    state.set_concolic(*ty, *param, param_symex, bcx);
                }
            }
            bcx.switch_to_block(block);
            state.pushn(&tys, &block_return_values);
            if *starts_new_block {
                let next = state.block(state.ip.inc(), bcx);
                if !state.dead(bcx) {
                    bcx.ins().jump(next, &[]);
                }
                bcx.switch_to_block(next);
            }
        }

        ControlInstruction::Block { ty } | ControlInstruction::Loop { ty } => {
            let block = state.block(state.ip, bcx);
            let tys = wasm2tys(ty.params());
            if !state.dead(bcx) {
                let mut params = state.popn(&tys, bcx);
                params_augument_concolic(&mut params, state);
                bcx.ins().jump(block, &values_to_blockargs(&params));
                state.mark_dead(bcx);
            }
            let mut block_params = Vec::new();
            for ty in ty.params() {
                let param = bcx.append_block_param(block, super::wasm2ty(ty));
                block_params.push(param);
            }
            if state.options.is_concolic() {
                for (param, ty) in block_params.iter().zip(&tys) {
                    let param_symex = bcx.append_block_param(block, types::I32);
                    state.set_concolic(*ty, *param, param_symex, bcx);
                }
            }
            if matches!(op, ControlInstruction::Block { .. }) {
                bcx.seal_block(block); // we can only re-enter loop headers
            }
            bcx.switch_to_block(block);
            state.push_control_frame();
            state.pushn(&tys, &block_params);
            if matches!(op, ControlInstruction::Loop { .. }) {
                // entry and every back-edge run the header block's charge
                state.instrument_bb_start(bcx, state.loc());
            }
        }

        ControlInstruction::If {
            ty,
            else_operator_index,
            end_operator_index,
        } => {
            let param_tys = wasm2tys(ty.params());
            if state.dead(bcx) {
                state.adjust_pop_push(&[I32], &[]);
                // The if's params belong to the new control frame. Stash them
                // so that the else arm can start from the same stack.
                let params = state.pop_entries(param_tys.len());
                state.push_control_frame();
                state.push_entries(&params);
                state.if_params.insert(state.ip, params);
                return;
            }

            let cond = state.pop1(I32, bcx);

            if state.options.is_concolic() {
                let caller = state.loc();
                translate_concolic_push_path_constraint_nz(cond, caller, state, bcx);
            }

            let params = state.pop_entries(param_tys.len());
            state.push_control_frame();
            state.push_entries(&params);
            state.if_params.insert(state.ip, params);
            let cont = state.block(state.ip, bcx);

            let then_block = bcx.create_block();
            let intermediate_block = bcx.create_block();
            bcx.ins()
                .brif(cond, then_block, &[], intermediate_block, &[]);
            bcx.seal_block(then_block);
            bcx.seal_block(intermediate_block);

            bcx.switch_to_block(then_block);
            let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, state.ip.inc());
            state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
            if !state.dead(bcx) {
                bcx.ins().jump(cont, &[]);
            }

            bcx.switch_to_block(intermediate_block);
            if let Some(else_index) = else_operator_index {
                let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, *else_index);
                state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
                let else_block = state.block(*else_index, bcx);
                if !state.dead(bcx) {
                    bcx.ins().jump(else_block, &[]);
                }
                bcx.seal_block(else_block);
            } else {
                // No else arm: the false edge skips to after the `end`, passing
                // the if's params through as its results (validation ensures
                // they have the same types).
                let edge = crate::instrumentation::Edge::new(
                    state.fidx,
                    state.ip,
                    end_operator_index.inc(),
                );
                state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
                let end_block = state.block(*end_operator_index, bcx);
                let mut params = state.peekn(param_tys.len(), bcx);
                params_augument_concolic(&mut params, state);
                if !state.dead(bcx) {
                    bcx.ins().jump(end_block, &values_to_blockargs(&params));
                }
            }

            bcx.seal_block(cont);
            bcx.switch_to_block(cont);
        }

        ControlInstruction::Else {
            if_operator_index,
            end_operator_index,
            target_params,
        } => {
            debug_assert!(target_params.results().is_empty());
            if state.dead(bcx) {
                // state.adjust_pop_push_fty(target_params);
                state.pop_control_frame();
                state.push_control_frame();
            } else {
                let end_block = state.block(*end_operator_index, bcx);
                let param_tys = wasm2tys(target_params.params());
                let mut params = state.popn(&param_tys, bcx);
                params_augument_concolic(&mut params, state);
                bcx.ins().jump(end_block, &values_to_blockargs(&params));
                state.mark_dead(bcx);
            }
            let params = state.if_params[if_operator_index].clone();
            state.push_entries(&params);
            let else_block = state.block(state.ip, bcx);
            bcx.switch_to_block(else_block);
        }

        ControlInstruction::Br {
            cfg_target,
            block_target,
            target_params,
        } => {
            if state.dead(bcx) {
                return state.adjust_pop_push_fty(target_params);
            }
            let target = state.block(*block_target, bcx);
            let param_tys = wasm2tys(target_params.params());
            let mut params = state.popn(&param_tys, bcx);
            params_augument_concolic(&mut params, state);
            let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, *cfg_target);
            state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
            if !state.dead(bcx) {
                bcx.ins().jump(target, &values_to_blockargs(&params));
                state.mark_dead(bcx);
            }
            // NOTE: br should always be followed by end?
        }

        ControlInstruction::BrIf {
            cfg_target,
            block_target,
            target_params,
        } => {
            if state.dead(bcx) {
                return state.adjust_pop_push(&[I32], &[]);
            }
            let target = state.block(*block_target, bcx);
            let else_block = bcx.create_block();
            let cond = state.pop1(I32, bcx);

            if state.options.is_concolic() {
                let caller = state.loc();
                translate_concolic_push_path_constraint_nz(cond, caller, state, bcx);
            }

            let jump_block = bcx.create_block();
            bcx.ins().brif(cond, jump_block, &[], else_block, &[]);

            bcx.seal_block(jump_block);
            bcx.switch_to_block(jump_block);
            let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, *cfg_target);
            state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
            let mut params = state.peekn(target_params.params().len(), bcx);
            if !state.dead(bcx) {
                params_augument_concolic(&mut params, state);
                bcx.ins().jump(target, &values_to_blockargs(&params));
            }

            bcx.seal_block(else_block);
            bcx.switch_to_block(else_block);
            let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, state.ip.inc());
            state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
        }

        ControlInstruction::BrTable {
            targets,
            default,
            block_targets,
            block_default,
            target_params,
        } => {
            if state.dead(bcx) {
                return state.adjust_pop_push(&[I32], &[]);
            }
            let val = state.pop1(I32, bcx);
            let mut params = state.peekn(target_params.params().len(), bcx);
            params_augument_concolic(&mut params, state);
            let params = values_to_blockargs(&params);

            if state.options.is_concolic() {
                // TODO: explicitly solve for targets with different funcs?
                let caller = state.loc();
                translate_concolic_push_path_constraint_eq(val, I32, caller, state, bcx);
            }

            let default_target = state.block(*block_default, bcx);
            let default_block = bcx.create_block();
            let jump_blocks: Vec<Block> = targets.iter().map(|_| bcx.create_block()).collect();

            let data = JumpTableData::new(
                bcx.func.dfg.block_call(default_block, &[]),
                &jump_blocks
                    .iter()
                    .map(|block| bcx.func.dfg.block_call(*block, &[]))
                    .collect::<Vec<_>>(),
            );
            let jt = bcx.create_jump_table(data);
            bcx.ins().br_table(val, jt);
            state.mark_dead(bcx);

            for ((target, block_target), block) in
                targets.iter().zip(block_targets).zip(jump_blocks.iter())
            {
                bcx.seal_block(*block);
                bcx.switch_to_block(*block);
                let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, *target);
                state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
                if !state.dead(bcx) {
                    let target_block = state.block(*block_target, bcx);
                    bcx.ins().jump(target_block, &params);
                }
            }

            bcx.seal_block(default_block);
            bcx.switch_to_block(default_block);
            let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, *default);
            state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
            if !state.dead(bcx) {
                bcx.ins().jump(default_target, &params);
                state.mark_dead(bcx);
            }
        }

        ControlInstruction::Return => {
            state.iter_passes(bcx, |pass, ctx| pass.instrument_function_ret(ctx));

            let rets = wasm2tys(state.fspec().ty.results());
            if state.dead(bcx) {
                return state.adjust_pop_push(&rets, &[]);
            }
            let mut rvals = state.popn(&rets, bcx);
            if state.options.is_concolic() {
                let concolic_vars = rvals
                    .iter()
                    .map(|el| state.get_concolic(el))
                    .collect::<Vec<_>>();
                rvals.extend_from_slice(&concolic_vars);
            }

            if state.options.debug_trace.enabled() {
                let s = format!("returning from {} by explicit return", state.fspec().symbol);
                super::builtins::translate_debug_log(s, state, bcx);
            }
            state.fuel_flush(bcx);
            bcx.ins().return_(&rvals);
            state.mark_dead(bcx);
        }

        ControlInstruction::Call {
            function_index,
            function_ty,
        } => {
            if state.dead(bcx) {
                return state.adjust_pop_push_fty(function_ty);
            }

            // if bcx.is_pristine() { .. }
            if bcx.func.layout.entry_block().is_none() {
                bcx.ins().nop(); // FIXME(cranelift): thread 'main' panicked at 'Function is empty'
            }

            if state.spec.functions[*function_index as usize].is_stub {
                let fspec = &state.spec.functions[*function_index as usize];
                let op = WFOperator::Builtin {
                    name: fspec._symbol.clone().unwrap(),
                    ty: fspec.ty.clone(),
                };
                state.translate_op(&op, bcx, state.ip);
            } else {
                translate_call(
                    function_ty,
                    state,
                    bcx,
                    Callee::Direct {
                        function_index: *function_index,
                    },
                );
            }
        }

        ControlInstruction::CallIndirect {
            function_ty,
            table_index,
        } => {
            // TODO: call_indirect support is very scuffed.
            // we should at least confirm the target signature.

            if state.dead(bcx) {
                state.adjust_pop_push(&[I32], &[]); // callee idx
                return state.adjust_pop_push_fty(function_ty);
            }

            let callee_idx = state.pop1(I32, bcx);

            if state.options.is_concolic() {
                let caller = state.loc();
                translate_concolic_push_path_constraint_eq(callee_idx, I32, caller, state, bcx);
            }

            let sig = {
                let mut signature = Signature::new(isa::CallConv::Fast);
                for param in function_ty.params() {
                    signature.params.push(AbiParam::new(super::wasm2ty(param)));
                }
                for ret in function_ty.results() {
                    signature.returns.push(AbiParam::new(super::wasm2ty(ret)));
                }

                if state.options.is_concolic() {
                    let symval = AbiParam::new(ir::types::I32);
                    for _ in function_ty.params() {
                        signature.params.push(symval);
                    }
                    for _ in function_ty.results() {
                        signature.returns.push(symval);
                    }
                }

                signature.params.push(ir::AbiParam::special(
                    state.ptr_ty(),
                    ir::ArgumentPurpose::VMContext,
                ));
                signature
            };

            let sigref = state.import_signature(sig, bcx);
            let table_len;
            let table_ptr;
            let sig_ptr_raw;
            {
                let table = &state.vmctx.tables[*table_index as usize];
                table_ptr = table.as_ptr();
                table_len = table.len();
                sig_ptr_raw = state.vmctx.table_sigs[*table_index as usize].as_ptr();
            }
            let expected_sig = state.spec.canonical_type_id(function_ty) as i64;
            let ptr = state.host_ptr(bcx, table_ptr);
            let sig_ptr = state.host_ptr(bcx, sig_ptr_raw);
            // bounds check
            let bounds = bcx.ins().iconst(I32, table_len as i64);
            let oob = bcx
                .ins()
                .icmp(IntCC::UnsignedGreaterThanOrEqual, callee_idx, bounds);

            bcx.ins()
                .trapnz(oob, state.trap_abort(AbortCode::TableOutOfBounds));

            let callee_idx = bcx.ins().sextend(I64, callee_idx);

            // signature check: a mismatch (or the u32::MAX empty-slot sentinel)
            // traps before we dispatch to a bad pointer
            let sig_offset = bcx.ins().imul_imm_u(callee_idx, 4);
            let sig_addr = bcx.ins().iadd(sig_ptr, sig_offset);
            let slot_sig = bcx
                .ins()
                .load(I32, ir::MemFlagsData::trusted(), sig_addr, 0);
            let want_sig = bcx.ins().iconst(I32, expected_sig);
            let sig_mismatch = bcx.ins().icmp(IntCC::NotEqual, slot_sig, want_sig);
            bcx.ins().trapnz(
                sig_mismatch,
                state.trap_abort(AbortCode::IndirectCallTypeMismatch),
            );

            let callee_offset = bcx.ins().imul_imm_u(callee_idx, 8);
            let ptr = bcx.ins().iadd(ptr, callee_offset);
            let callee = bcx
                .ins()
                .load(state.ptr_ty(), ir::MemFlagsData::trusted(), ptr, 0);

            translate_call(function_ty, state, bcx, Callee::Indirect { sigref, callee });
            // TODO: insert edges?
        }

        ControlInstruction::TryTable {
            ty,
            end_operator_index,
            catches,
        } => {
            // Same as `Block`, plus a dispatch block that calls in the body
            // jump to when they return with an exception in flight.
            let block = state.block(state.ip, bcx);
            let tys = wasm2tys(ty.params());
            if !state.dead(bcx) {
                let mut params = state.popn(&tys, bcx);
                params_augument_concolic(&mut params, state);
                bcx.ins().jump(block, &values_to_blockargs(&params));
                state.mark_dead(bcx);
            }
            let dispatch = bcx.create_block();
            bcx.switch_to_block(dispatch);
            translate_catch_dispatch(catches, state, bcx);

            let mut block_params = Vec::new();
            for ty in ty.params() {
                let param = bcx.append_block_param(block, super::wasm2ty(ty));
                block_params.push(param);
            }
            if state.options.is_concolic() {
                for (param, ty) in block_params.iter().zip(&tys) {
                    let param_symex = bcx.append_block_param(block, types::I32);
                    state.set_concolic(*ty, *param, param_symex, bcx);
                }
            }
            bcx.seal_block(block);
            bcx.switch_to_block(block);
            state.push_control_frame();
            state.pushn(&tys, &block_params);
            state.try_scopes.push((*end_operator_index, dispatch));
            let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, state.ip.inc());
            state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
        }

        ControlInstruction::Throw { tag_id, tag_ty } => {
            if state.dead(bcx) {
                return state.adjust_pop_push_fty(tag_ty);
            }
            let tys = wasm2tys(tag_ty.params());
            assert!(tys.len() <= EXN_MAX_ARGS, "tag with too many parameters");
            let vals = state.popn(&tys, bcx);
            let vmctx = super::builtins::fetch_vmctx(bcx);
            for (i, val) in vals.iter().enumerate() {
                bcx.ins().store(
                    ir::MemFlagsData::trusted(),
                    *val,
                    vmctx,
                    (std::mem::offset_of!(VMContext, exn_args) + i * 8) as i32,
                );
            }
            // exn_pending and exn_ref (not rethrown from an exnref)
            const {
                assert!(
                    std::mem::offset_of!(VMContext, exn_ref)
                        == std::mem::offset_of!(VMContext, exn_pending) + 4
                )
            };
            let pending = bcx.ins().iconst(I64, *tag_id as i64 + 1);
            bcx.ins().store(
                ir::MemFlagsData::trusted(),
                pending,
                vmctx,
                std::mem::offset_of!(VMContext, exn_pending) as i32,
            );
            let site = crate::ir::Location {
                function: state.fidx,
                index: state.ip.0,
            };
            let site = bcx.ins().iconst(I64, site.as_u64() as i64);
            bcx.ins().store(
                ir::MemFlagsData::trusted(),
                site,
                vmctx,
                std::mem::offset_of!(VMContext, exn_site) as i32,
            );
            let none = bcx.ins().iconst(I32, 0);
            bcx.ins().store(
                ir::MemFlagsData::trusted(),
                none,
                vmctx,
                std::mem::offset_of!(VMContext, exn_unwound_len) as i32,
            );
            translate_exn_propagate(state.try_scopes.len(), state, bcx);
            state.mark_dead(bcx);
        }

        ControlInstruction::ThrowRef => {
            if state.dead(bcx) {
                return state.adjust_pop_push(&[I64], &[]);
            }
            let exnref = state.pop1(I64, bcx);
            let code = state.trap_abort(AbortCode::NullExceptionReference);
            bcx.ins().trapz(exnref, code);
            let leaves_frame = state.try_scopes.is_empty() && !state.spec.exnref_escapes();
            let leaves_frame = bcx.ins().iconst(I32, leaves_frame as i64);
            state.host_call(
                bcx,
                super::builtins::builtin_exn_rethrow as unsafe extern "C" fn(_, _, _),
                &[exnref, leaves_frame],
            );
            translate_exn_propagate(state.try_scopes.len(), state, bcx);
            state.mark_dead(bcx);
        }
    }
}

// Continue unwinding with the exception in flight: to the dispatch block of
// the innermost of the first `scopes` enclosing try_tables, or else to the
// caller, which checks `exn_pending` after every call.
fn translate_exn_propagate(scopes: usize, state: &mut FuncTranslator, bcx: &mut FunctionBuilder) {
    if scopes > 0 {
        let (_, dispatch) = state.try_scopes[scopes - 1];
        bcx.ins().jump(dispatch, &[]);
        return;
    }
    let site = crate::ir::Location {
        function: state.fidx,
        index: state.ip.0,
    };
    let site = bcx.ins().iconst(I64, site.as_u64() as i64);
    state.host_call(
        bcx,
        super::builtins::builtin_exn_unwind_frame as unsafe extern "C" fn(_, _),
        &[site],
    );
    state.iter_passes(bcx, |pass, ctx| pass.instrument_function_ret(ctx));
    // the results are never looked at
    let mut rvals = Vec::new();
    for ty in wasm2tys(state.fspec().ty.results()) {
        rvals.push(match ty {
            F32 => bcx.ins().f32const(0.0),
            F64 => bcx.ins().f64const(0.0),
            ty => bcx.ins().iconst(ty, 0),
        });
    }
    if state.options.is_concolic() {
        for _ in 0..rvals.len() {
            rvals.push(bcx.ins().iconst(I32, 0));
        }
    }
    state.fuel_flush(bcx);
    bcx.ins().return_(&rvals);
}

// Fills the current block with the catch clauses of a `try_table`: the first
// clause matching the tag of the exception in flight takes it and branches to
// its label with the payload, otherwise the exception propagates outwards.
fn translate_catch_dispatch(
    catches: &[crate::ir::operators::CatchClause],
    state: &mut FuncTranslator,
    bcx: &mut FunctionBuilder,
) {
    let outer_scopes = state.try_scopes.len();
    let vmctx = super::builtins::fetch_vmctx(bcx);
    let pending = bcx.ins().load(
        I32,
        ir::MemFlagsData::trusted(),
        vmctx,
        std::mem::offset_of!(VMContext, exn_pending) as i32,
    );
    for catch in catches {
        let next = if let Some(tag) = catch.tag_id {
            let matches = bcx.ins().icmp_imm_u(IntCC::Equal, pending, tag as i64 + 1);
            let take = bcx.create_block();
            let next = bcx.create_block();
            bcx.ins().brif(matches, take, &[], next, &[]);
            bcx.seal_block(take);
            bcx.seal_block(next);
            bcx.switch_to_block(take);
            Some(next)
        } else {
            None
        };

        let mut tys = wasm2tys(&catch.payload);
        let mut vals = Vec::new();
        for (i, ty) in tys.iter().enumerate() {
            vals.push(bcx.ins().load(
                *ty,
                ir::MemFlagsData::trusted(),
                vmctx,
                (std::mem::offset_of!(VMContext, exn_args) + i * 8) as i32,
            ));
        }
        if catch.with_ref {
            let [exnref] = state.host_call(
                bcx,
                super::builtins::builtin_exn_capture as unsafe extern "C" fn(_) -> u64,
                &[],
            );
            tys.push(I64);
            vals.push(exnref);
        }
        let none = bcx.ins().iconst(I32, 0);
        bcx.ins().store(
            ir::MemFlagsData::trusted(),
            none,
            vmctx,
            std::mem::offset_of!(VMContext, exn_pending) as i32,
        );
        for (val, ty) in vals.iter().zip(&tys) {
            state.set_concolic_concrete(*ty, *val, bcx);
        }
        params_augument_concolic(&mut vals, state);
        let edge = crate::instrumentation::Edge::new(state.fidx, state.ip, catch.cfg_target);
        state.iter_passes(bcx, |pass, ctx| pass.instrument_edge(edge, ctx));
        if !state.dead(bcx) {
            let target = state.block(catch.block_target, bcx);
            bcx.ins().jump(target, &values_to_blockargs(&vals));
        }

        match next {
            Some(next) => bcx.switch_to_block(next),
            // nothing gets past a catch_all
            None => return,
        }
    }
    translate_exn_propagate(outer_scopes, state, bcx);
}

enum Callee {
    Direct { function_index: u32 },
    Indirect { sigref: SigRef, callee: Value },
}

fn translate_call(
    function_ty: &wasmparser::FuncType,
    state: &mut FuncTranslator,
    bcx: &mut FunctionBuilder,
    callee: Callee,
) {
    if state.dead(bcx) {
        return state.adjust_pop_push_fty(function_ty);
    }

    let param_tys = wasm2tys(function_ty.params());
    let return_tys = wasm2tys(function_ty.results());
    let mut params = state.popn(&param_tys, bcx);
    let instr_callee = match callee {
        Callee::Direct { function_index } => Some(function_index),
        Callee::Indirect { .. } => None,
    };
    state.iter_passes(bcx, |pass, ctx| {
        pass.instrument_call(instr_callee.map(FuncIdx), &params, &param_tys, ctx)
    });
    if state.dead(bcx) {
        return state.adjust_pop_push(&[], &return_tys);
    }

    params_augument_concolic(&mut params, state);
    let vmctx = super::builtins::fetch_vmctx(bcx);

    params.push(vmctx);

    state.fuel_flush(bcx);
    let call = match callee {
        Callee::Direct { function_index } => {
            bcx.ins().call(state.func_ref(function_index), &params)
        }
        Callee::Indirect { sigref, callee } => bcx.ins().call_indirect(sigref, callee, &params),
    };
    state.fuel_reload(bcx);

    if state.spec.uses_exceptions() {
        // The callee returns normally with an exception in flight.
        let vmctx = super::builtins::fetch_vmctx(bcx);
        let pending = bcx.ins().load(
            I32,
            ir::MemFlagsData::trusted(),
            vmctx,
            std::mem::offset_of!(VMContext, exn_pending) as i32,
        );
        let unwind = bcx.create_block();
        let cont = bcx.create_block();
        bcx.set_cold_block(unwind);
        bcx.ins().brif(pending, unwind, &[], cont, &[]);
        bcx.seal_block(unwind);
        bcx.seal_block(cont);
        bcx.switch_to_block(unwind);
        translate_exn_propagate(state.try_scopes.len(), state, bcx);
        bcx.switch_to_block(cont);
    }

    let mut inst_results = bcx.inst_results(call).to_vec();

    if state.options.is_concolic() {
        let symvals = inst_results.split_off(function_ty.results().len());
        for ((val, symval), ty) in inst_results.iter().zip(symvals).zip(&return_tys) {
            state.set_concolic(*ty, *val, symval, bcx);
        }
    }

    state.iter_passes(bcx, |pass, ctx| {
        pass.instrument_call_return(instr_callee.map(FuncIdx), &inst_results, &return_tys, ctx)
    });
    state.pushn(&return_tys, &inst_results);
}
