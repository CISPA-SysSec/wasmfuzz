use clap::Parser;
use rand::RngExt;
use std::{
    io::{BufRead, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use crate::{
    fuzzer::opts::{FlagBool, InstrumentationOpts},
    instrumentation::EdgeCoveragePass,
    ir::ModuleSpec,
    jit::{
        DebugTrace, FeedbackOptions, JitFuzzingSession, Stats, TracingOptions, module::TrapKind,
    },
};

mod cmin;
#[cfg(feature = "concolic")]
mod concolic_explore;
#[cfg(feature = "reports")]
pub(crate) mod cov_html;
mod doctor;
mod jit_replay;
#[cfg(feature = "reports")]
mod hangs;
#[cfg(feature = "reports")]
pub(crate) mod lcov;
mod misc_eval;
mod monitor_cov;

#[derive(Parser)]
pub(crate) struct Opts {
    // /// A level of verbosity, and can be used multiple times
    // #[clap(short, long, parse(from_occurrences))]
    // verbose: i32,
    #[clap(subcommand)]
    subcmd: Subcommand,
}

#[derive(Parser)]
pub(crate) enum Subcommand {
    #[clap(hide = true)]
    CorpusInfo {
        program: PathBuf,
        #[clap(long)]
        dir: Option<String>,
        #[clap(long)]
        csv_out: String,
    },
    /// Run a single input.
    RunInput {
        program: PathBuf,
        inputs: Vec<String>,
        #[clap(
            long,
            value_enum,
            require_equals = true,
            num_args = 0..=1,
            default_missing_value = "instr"
        )]
        trace: Option<DebugTrace>,
        #[clap(long)]
        verbose_jit: bool,
        #[clap(long, default_value = "true")]
        print_stdout: FlagBool,
        #[clap(long, default_value = "false")]
        run_from_snapshot: FlagBool,
        #[clap(long)]
        input_size_limit: Option<usize>,
        #[clap(long)]
        memory_limit_pages: Option<u32>,
        #[clap(long, default_value = "2000000000")]
        instruction_limit: u64,
    },
    /// Check the system configuration and WebAssembly module for potential issues.
    Doctor {
        program: Option<String>,
    },
    /// Evaluate an input generator by assigning a score to desired coverage properties.
    #[clap(hide = true)]
    CoverageGym {
        program: PathBuf,
        generator: String,
        #[clap(long, default_value = "10000")]
        execs: usize,
        #[clap(long, default_value = "3")]
        simple_mutations_per_exec: usize,
        #[clap(long, default_value = "1000000")]
        instruction_limit: u64,
        #[clap(long)]
        cov_html: Option<PathBuf>,
        #[clap(long)]
        json_out: Option<PathBuf>,
    },
    /// Run a single specified input (repeatedly for timing).
    #[clap(hide = true)]
    BenchInput {
        program: PathBuf,
        inputs: Vec<String>,
        #[clap(long)]
        trace: bool,
        #[clap(long)]
        verbose: bool,
        #[clap(long, default_value = "true")]
        run_from_snapshot: FlagBool,
        /// Compile with the instrumentation passes selected by -i instead of
        /// with no feedback at all (the latter measures raw execution speed).
        #[clap(long, default_value = "false")]
        instrument: FlagBool,
        #[clap(long, default_value = "1000000")]
        execs: u32,
        #[clap(flatten)]
        i: InstrumentationOpts,
    },
    /// Collect concolic traces for each input and try to flip branches for new coverage
    #[cfg(feature = "concolic")]
    ConcolicExplore {
        program: PathBuf,
        inputs: Vec<String>,
        #[clap(long)]
        dir: Option<String>,
    },
    /// Run various fuzzing configurations as an ensemble.
    Fuzz(crate::fuzzer::orc::CliOpts),
    /// Remove uninteresting inputs from corups.
    Cmin(cmin::CminOpts),
    /// Minimize crashing input.
    Tmin {
        program: PathBuf,
        input: PathBuf,
    },
    /// Watch directory for new entries and report total coverage over time.
    MonitorCov(monitor_cov::MonitorCovOpts),
    /// Record the instructions (fuel) each input uses, for hang triage.
    #[cfg(feature = "reports")]
    FuelCensus(hangs::FuelCensusOpts),
    /// Print the hottest functions and basic blocks of one (slow) input.
    #[cfg(feature = "reports")]
    HotProfile(hangs::HotProfileOpts),
    /// Minimise a hanging input while keeping its hottest basic block.
    #[cfg(feature = "reports")]
    HangTmin(hangs::HangTminOpts),
    /// Attribute the fuel of a set of inputs to functions and call sites.
    #[cfg(feature = "reports")]
    FuelProfile(hangs::FuelProfileOpts),
    #[cfg(feature = "concolic_bitwuzla")]
    CheckConcolic {
        program: PathBuf,
        input: String,
    },
    ShowConcolic {
        program: PathBuf,
        input: String,
    },
    ShowCmplog {
        program: PathBuf,
        input: String,
    },
    /// Collect line coverage from debug information.
    #[cfg(feature = "reports")]
    Lcov(lcov::LcovOpts),
    /// Create a line coverage report from the source code embedded in the module's debug info.
    #[cfg(feature = "reports")]
    CovHtml(cov_html::HtmlCovOpts),
    /// Run corpus on program and evaluate instrumentation pass relationship
    #[clap(hide = true)]
    EvalPassCorr {
        program: PathBuf,
        corpus: PathBuf,
        #[clap(long)]
        jsonl_out_path: PathBuf,
    },
    #[clap(hide = true)]
    EvalPassSpeed {
        program: PathBuf,
        corpus: PathBuf,
        #[clap(long)]
        jsonl_out_path: PathBuf,
    },
    /// Replay a corpus with fixed passes: feedback fingerprint + execs/s.
    #[clap(hide = true)]
    JitReplay {
        program: PathBuf,
        corpus: PathBuf,
        /// `warmup`, `all`, or a comma list of FeedbackOptions fields.
        #[clap(long, default_value = "warmup")]
        passes: String,
        #[clap(long, default_value = "3")]
        rounds: usize,
        #[clap(long)]
        max_inputs: Option<usize>,
        /// 0 disables fuel instrumentation.
        #[clap(long, default_value = "100000000")]
        instruction_limit: u64,
        #[clap(long, default_value = "true")]
        cmplog: FlagBool,
        #[clap(long)]
        json_out: Option<PathBuf>,
    },
    #[clap(hide = true)]
    EvalPagesTouched {
        program: PathBuf,
        corpus: PathBuf,
        #[clap(long)]
        jsonl_out_path: PathBuf,
    },
    #[clap(hide = true)]
    EvalSnapshotPerf {
        #[clap(long, default_value = "420")]
        pages: usize,
        #[clap(long, default_value = "69")]
        touch: usize,
        #[clap(long, default_value = "10000")]
        iters: usize,
        /// Run this many worker threads at once, each with its own mapping.
        #[clap(long, default_value = "1")]
        threads: usize,
    },
    /// Extract embedded sources from the debug info.
    #[clap(hide = true)]
    DumpEmbeddedSources {
        program: PathBuf,
        output: PathBuf,
        #[clap(long)]
        no_prefix: bool,
    },
    #[clap(hide = true)]
    #[cfg(feature = "reports")]
    CorpusBlame {
        program: PathBuf,
        corpus: PathBuf,
        file: Option<String>,
    },
    #[clap(hide = true)]
    CovDelta {
        program: PathBuf,
        #[clap(short, long)]
        a: Vec<PathBuf>,
        #[clap(short, long)]
        b: Vec<PathBuf>,
    },
}

fn parse_program(path: &Path) -> Arc<ModuleSpec> {
    // Note: `wat::parse_file` also handles .wasm files
    #[cfg(feature = "compressed_harnesses")]
    let module_binary = if path.extension() == Some(std::ffi::OsStr::new("zst")) {
        let data = std::fs::read(path).unwrap();
        zstd::decode_all(data.as_slice()).unwrap()
    } else {
        wat::parse_file(path).unwrap()
    };
    #[cfg(not(feature = "compressed_harnesses"))]
    let module_binary = wat::parse_file(path).unwrap();

    use wasmparser::WasmFeatures;
    let features = WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::MULTI_VALUE
        | WasmFeatures::BULK_MEMORY
        | WasmFeatures::FLOATS
        | WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::REFERENCE_TYPES
        // try_table/exnref only; legacy try/catch modules need converting
        | WasmFeatures::EXCEPTIONS;
    wasmparser::Validator::new_with_features(features)
        .validate_all(&module_binary)
        .expect("wasm file is using unsupported feature proposals");

    Arc::new(
        ModuleSpec::parse(path.file_name().unwrap().to_str().unwrap(), &module_binary).unwrap(),
    )
}

fn gather_inputs_paths(dir: &Option<PathBuf>, inputs_paths: &[String], sort: bool) -> Vec<PathBuf> {
    let mut paths: Vec<_> = inputs_paths.iter().map(PathBuf::from).collect();
    if let Some(dir) = dir {
        paths.insert(0, dir.clone());
    }
    let mut inputs_paths = Vec::new();
    for path in paths {
        if path.is_dir() {
            for entry in std::fs::read_dir(path).expect("failed to list corpus dir") {
                let entry = entry.unwrap();
                inputs_paths.push(entry.path());
            }
        } else {
            inputs_paths.push(path);
        }
    }
    if sort {
        inputs_paths.sort();
    }
    inputs_paths
}

/// `run-input`: run `inputs` in order on one session. Stops at the first crash; other stops
/// (OutOfFuel, memory limit, exit) are reported and the batch goes on. Each verdict line names
/// its testcase, so callers need not attribute it by line order.
pub(crate) fn run_input_batch(
    sess: &mut JitFuzzingSession,
    inputs: &[PathBuf],
    size_limit: usize,
    print_stdout: bool,
    stats: &mut Stats,
    out: &mut impl Write,
) {
    for input in inputs {
        writeln!(out, "Testcase: {input:?}").unwrap();
        let testcase = std::fs::read(input).expect("couldn't read input");
        let size = testcase.len();
        if size > size_limit {
            writeln!(
                out,
                "Testcase: {input:?}: skipped due to size limit ({size} > {size_limit})"
            )
            .unwrap();
            continue;
        }
        let res = sess.run_tracing(&testcase, stats).err().clone();

        if print_stdout {
            let stdout = &sess.tracing_context().stdout;
            for line in stdout.lines() {
                if let Ok(line) = line {
                    eprintln!("[STDOUT] {}", line);
                } else {
                    let data = String::from_utf8_lossy(stdout);
                    eprintln!("[STDOUT:invalid utf-8] {data:?}");
                    break;
                }
            }
        }

        if let Some(trap_kind) = res {
            if trap_kind.is_crash() {
                if let Some(site) = sess.describe_uncaught_exception(&trap_kind, crate::jit::CompilationKind::Tracing) {
                    writeln!(out, "{site} (testcase {input:?})").unwrap();
                }
                writeln!(
                    out,
                    "execution trapped with {trap_kind:?} which indicates that the target crashed (testcase {input:?})"
                )
                .unwrap();
                break;
            } else {
                writeln!(out, "execution stopped with {trap_kind:?} (testcase {input:?})").unwrap();
            }
        }
    }
}

pub(crate) fn main() {
    let opts: Opts = Opts::parse();

    match opts.subcmd {
        Subcommand::RunInput {
            program,
            inputs,
            trace,
            verbose_jit,
            print_stdout,
            run_from_snapshot,
            input_size_limit,
            memory_limit_pages,
            instruction_limit,
        } => {
            let inputs = gather_inputs_paths(&None, &inputs, true);
            let mod_spec = parse_program(&program);
            let mut stats = Stats::default();
            let mut sess = JitFuzzingSession::builder(mod_spec)
                .debug_trace(trace.unwrap_or(DebugTrace::Disabled))
                // .feedback(i.to_feedback_opts())
                .feedback(FeedbackOptions::nothing())
                .tracing(TracingOptions {
                    stdout: *print_stdout,
                    ..TracingOptions::default()
                })
                .verbose(verbose_jit)
                .instruction_limit(Some(instruction_limit))
                .optimize_for_compilation_time(inputs.len() <= 10)
                .run_from_snapshot(*run_from_snapshot)
                .memory_limit_pages(memory_limit_pages)
                .build();
            if inputs.is_empty() {
                println!("No input specified. Exiting.")
            }

            let size_limit = input_size_limit.unwrap_or(crate::TEST_CASE_SIZE_LIMIT);
            assert!(size_limit <= crate::TEST_CASE_SIZE_LIMIT);

            run_input_batch(
                &mut sess,
                &inputs,
                size_limit,
                *print_stdout,
                &mut stats,
                &mut std::io::stdout(),
            );
        }
        Subcommand::BenchInput {
            program,
            inputs,
            trace,
            verbose,
            execs,
            i,
            run_from_snapshot,
            instrument,
        } => {
            let inputs = gather_inputs_paths(&None, &inputs, true);
            let mod_spec = parse_program(&program);
            let mut stats = Stats::default();
            let mut sess = JitFuzzingSession::builder(mod_spec)
                .debug_trace(if trace {
                    DebugTrace::Instruction
                } else {
                    DebugTrace::Disabled
                })
                .feedback(if *instrument {
                    i.to_feedback_opts()
                } else {
                    FeedbackOptions::nothing()
                })
                .tracing(TracingOptions {
                    stdout: true,
                    ..TracingOptions::default()
                })
                .verbose(verbose)
                .run_from_snapshot(*run_from_snapshot)
                .build();
            sess.initialize(&mut stats);

            let mut testcases = Vec::new();
            for inp in &inputs {
                if verbose {
                    println!("Testcase: {inp:?}");
                }
                let testcase = std::fs::read(inp).expect("couldn't read seed");
                assert!(testcase.len() <= crate::TEST_CASE_SIZE_LIMIT);
                sess.run(&testcase, &mut stats).expect_ok();
                testcases.push(testcase);
            }

            if !testcases.is_empty() {
                // Cycle through all inputs instead of hammering a single one:
                // per-exec cost (and dirty page count in particular) varies a
                // lot between inputs, so one input isn't representative.
                println!("Bench: {} testcase(s) ({} execs)", testcases.len(), execs);
                let start = Instant::now();
                for i in 0u32..execs {
                    let testcase = &testcases[i as usize % testcases.len()];
                    sess.run(testcase, &mut stats).expect_ok();
                }
                let elapsed = start.elapsed();
                println!(
                    "done after {:?} ({:.02} exec/s, {:.02} us/exec)",
                    elapsed,
                    execs as f32 / elapsed.as_secs_f32(),
                    elapsed.as_secs_f64() * 1e6 / execs as f64,
                )
            }
        }
        #[cfg(feature = "concolic")]
        Subcommand::ConcolicExplore {
            program,
            inputs,
            dir,
        } => {
            let mod_spec = parse_program(&program);

            let concolic_provider = crate::concolic::ConcolicProvider::new(Some(mod_spec.clone()));
            let mut explorer =
                concolic_explore::ConcolicExplorer::new(mod_spec, &concolic_provider);
            let dir = dir.map(|dir| crate::fuzzer::FuzzOpts::resolve_corpus_dir(dir, &program));
            let input_paths = gather_inputs_paths(&dir, &inputs, true);
            if input_paths.is_empty() {
                for i in 5..10 {
                    let inp = vec![b'x'; 1 << i];
                    explorer.feed(inp);
                }
            }
            for path in input_paths {
                let input = std::fs::read(&path).unwrap();
                explorer.feed(input);
            }
            while explorer.has_work() {
                explorer.work();
            }
            dbg!(explorer.traces.len());
            dbg!(explorer.new_finds);
        }
        Subcommand::CorpusInfo {
            program,
            dir,
            csv_out,
        } => {
            let dir = dir.map(|dir| crate::fuzzer::FuzzOpts::resolve_corpus_dir(dir, &program));
            let input_paths = gather_inputs_paths(&dir, &[], true);
            let mod_spec = parse_program(&program);

            let mut stats = Stats::default();
            let mut sess = JitFuzzingSession::builder(mod_spec.clone())
                .feedback(FeedbackOptions {
                    live_edges: true,
                    ..FeedbackOptions::nothing()
                })
                .instruction_limit(Some(2_000_000_000))
                .build();
            sess.initialize(&mut stats);

            // TODO: track steps/fuel per input?
            // Note: It would be nice to have a "time-to-input" column here!
            let mut csv_out = std::fs::File::create(csv_out).unwrap();
            writeln!(
                csv_out,
                "module,input,size,crashed,timeout,oom,exec_us,edge_cov,total_edge_cov"
            )
            .unwrap();
            for input_path in &input_paths {
                let input = std::fs::read(input_path).unwrap();
                sess.reset_pass_coverage();
                let start = std::time::Instant::now();
                let res = sess.run_reusable_fresh(&input, false, &mut stats);
                let exec_us = start.elapsed().as_micros();
                let is_crash = res.is_crash();
                let is_timeout = matches!(res.trap_kind, Some(TrapKind::OutOfFuel(_)));
                let is_oom = matches!(res.trap_kind, Some(TrapKind::OutOfMemory(_)));
                let edge_cov = sess.get_edge_cov().unwrap();
                if is_crash {
                    eprintln!("crash: {res:?} ({input_path:?})");
                }
                writeln!(
                    csv_out,
                    "{},{},{},{},{},{},{},{},",
                    mod_spec.filename,
                    input_path.file_stem().unwrap().to_string_lossy(),
                    input.len(),
                    is_crash as u8,
                    is_timeout as u8,
                    is_oom as u8,
                    exec_us,
                    edge_cov
                )
                .unwrap();
            }

            sess.reset_pass_coverage();
            let start = std::time::Instant::now();
            for input_path in &input_paths {
                let input = std::fs::read(input_path).unwrap();
                let _ = sess.run(&input, &mut stats);
            }
            let exec_us = start.elapsed().as_micros();
            let total_edge_cov = sess.get_edge_cov().unwrap();
            writeln!(
                csv_out,
                "{},,,,,,{},,{}",
                mod_spec.filename, exec_us, total_edge_cov
            )
            .unwrap();
        }
        #[cfg(feature = "reports")]
        Subcommand::Lcov(ref opts) => {
            let dir = opts.dir.as_ref().map(|dir| {
                crate::fuzzer::FuzzOpts::resolve_corpus_dir(dir.to_owned(), &opts.program)
            });
            let input_paths = gather_inputs_paths(&dir, &opts.seed_files, true);
            let mod_spec = parse_program(&opts.program);
            lcov::run(mod_spec, &input_paths, opts);
        }
        #[cfg(feature = "reports")]
        Subcommand::CovHtml(ref opts) => {
            let dir = opts.corpus.as_ref().map(|dir| {
                crate::fuzzer::FuzzOpts::resolve_corpus_dir(dir.to_owned(), &opts.program)
            });
            let input_paths = gather_inputs_paths(&dir, &opts.seed_files, true);
            let mod_spec = parse_program(&opts.program);
            cov_html::run(mod_spec, &input_paths, opts);
        }
        Subcommand::Fuzz(opts) => {
            let mod_spec = parse_program(&opts.g.program);
            crate::fuzzer::fuzz(mod_spec, opts);
        }
        #[cfg(feature = "reports")]
        Subcommand::FuelCensus(opts) => {
            let mod_spec = parse_program(&opts.program);
            hangs::fuel_census(mod_spec, opts);
        }
        #[cfg(feature = "reports")]
        Subcommand::FuelProfile(opts) => {
            let mod_spec = parse_program(&opts.program);
            hangs::fuel_profile(mod_spec, opts);
        }
        #[cfg(feature = "reports")]
        Subcommand::HotProfile(opts) => {
            let mod_spec = parse_program(&opts.program);
            hangs::hot_profile(mod_spec, opts);
        }
        #[cfg(feature = "reports")]
        Subcommand::HangTmin(opts) => {
            let mod_spec = parse_program(&opts.program);
            hangs::hang_tmin(mod_spec, opts);
        }
        Subcommand::Cmin(opts) => {
            let mod_spec = parse_program(&opts.program);
            cmin::run(mod_spec, opts);
        }
        Subcommand::Tmin { program, input } => {
            let mod_spec = parse_program(&PathBuf::from(&program));
            let input = std::fs::read(input).unwrap();

            {
                let mut stats = Stats::default();
                let mut sess = JitFuzzingSession::builder(mod_spec.clone())
                    .feedback(FeedbackOptions::nothing())
                    .build();
                sess.initialize(&mut stats);
                let res = sess.run(&input, &mut stats);
                assert!(res.is_crash());
            }

            let opts = crate::fuzzer::orc::CliOpts::parse_from(vec!["wasmfuzz-fuzz", "dummy.wasm"]);
            crate::fuzzer::fuzz(mod_spec, opts);

            todo!()
        }
        #[cfg(feature = "concolic_bitwuzla")]
        Subcommand::CheckConcolic { program, input } => {
            if cfg!(not(feature = "concolic_debug_verify")) {
                println!("[WARN] check-concolic without concolic_debug_verify feature");
            }

            let mod_spec = parse_program(&program);
            let mut stats = Stats::default();
            let mut sess = JitFuzzingSession::builder(mod_spec.clone())
                .feedback(FeedbackOptions::minimal_code_coverage())
                .tracing(TracingOptions {
                    concolic: true,
                    ..TracingOptions::default()
                })
                .build();
            sess.initialize(&mut stats);

            let input = std::fs::read(input).unwrap();
            assert!(input.len() <= crate::TEST_CASE_SIZE_LIMIT);
            sess.run_tracing_fresh(&input, &mut stats).unwrap();

            let context = sess
                .tracing_stage
                .instance
                .as_ref()
                .unwrap()
                .vmctx
                .concolic
                .clone();
            use crate::fuzzer::exhaustive::QueuedInputMutation;
            println!("running ConcolicOptimisticBitwuzla");
            let mut solver = crate::fuzzer::exhaustive::ConcolicOptimisticBitwuzla::new(
                &input,
                context.compact_to_trace(&input),
                mod_spec.clone(),
            );
            let mut _inp = input.clone();
            while solver.has_next() {
                solver.next(&mut _inp);
                if !solver.revert(&mut _inp) {
                    _inp.copy_from_slice(&input);
                }
            }

            println!("running ConcolicFlipPathsWithBitwuzla");
            let mut solver = crate::fuzzer::exhaustive::ConcolicFlipPathsWithBitwuzla::new(
                &input,
                context.compact_to_trace(&input),
                mod_spec,
            );
            let mut _inp = input.clone();
            while solver.has_next() {
                solver.next(&mut _inp);
                if !solver.revert(&mut _inp) {
                    _inp.copy_from_slice(&input);
                }
            }
        }
        Subcommand::ShowConcolic { program, input } => {
            let mod_spec = parse_program(&program);
            let mut stats = Stats::default();
            let mut sess = JitFuzzingSession::builder(mod_spec)
                .feedback(FeedbackOptions::nothing())
                .tracing(TracingOptions {
                    concolic: true,
                    ..TracingOptions::default()
                })
                .build();
            // sess.initialize(&mut stats);

            let input = std::fs::read(input).unwrap();
            assert!(input.len() <= crate::TEST_CASE_SIZE_LIMIT);
            let _res = sess.run_tracing_fresh(&input, &mut stats);

            let context = sess
                .tracing_stage
                .instance
                .as_ref()
                .unwrap()
                .vmctx
                .concolic
                .clone();

            let trace = context.compact_to_trace(&input);
            for ev in &trace.events {
                trace.symvals.debug_event(ev);
            }
        }
        Subcommand::ShowCmplog { program, input } => {
            let mod_spec = parse_program(&program);
            let input = std::fs::read(input).unwrap();
            let mut stats = Stats::default();
            let mut sess = JitFuzzingSession::builder(mod_spec)
                .feedback(FeedbackOptions::nothing())
                .tracing(TracingOptions {
                    cmplog: true,
                    ..TracingOptions::default()
                })
                .build();
            sess.initialize(&mut stats);
            let res = sess.run_tracing_fresh(&input, &mut stats).unwrap();
            for (loc, cmplog) in &res.cmplog {
                println!("{loc:?}");
                for cmp in cmplog {
                    println!("  {cmp:?}");
                }
            }
        }
        Subcommand::MonitorCov(opts) => monitor_cov::run(opts),
        Subcommand::EvalPassCorr {
            program,
            corpus,
            jsonl_out_path,
        } => {
            misc_eval::eval_pass_corr(&program, &corpus, &jsonl_out_path);
        }
        Subcommand::EvalPassSpeed {
            program,
            corpus,
            jsonl_out_path,
        } => {
            misc_eval::eval_pass_speed(&program, &corpus, &jsonl_out_path);
        }
        Subcommand::JitReplay {
            program,
            corpus,
            passes,
            rounds,
            max_inputs,
            instruction_limit,
            cmplog,
            json_out,
        } => jit_replay::run(
            &program,
            &corpus,
            &passes,
            rounds,
            max_inputs,
            instruction_limit,
            *cmplog,
            json_out.as_ref(),
        ),
        Subcommand::EvalPagesTouched {
            program,
            corpus,
            jsonl_out_path,
        } => {
            misc_eval::eval_pages_touched(&program, &corpus, &jsonl_out_path);
        }
        Subcommand::EvalSnapshotPerf {
            pages,
            touch,
            iters,
            threads,
        } => {
            misc_eval::eval_snapshot_perf(pages, touch, iters, threads);
        }
        Subcommand::Doctor { program } => doctor::run(program),

        Subcommand::CoverageGym {
            program,
            generator,
            execs,
            instruction_limit,
            cov_html,
            simple_mutations_per_exec,
            json_out,
        } => {
            use crate::instrumentation::{
                CodeCovInstrumentationPass, EdgeCoveragePass, EdgeShortestExecutionTracePass,
                FunctionCoveragePass, FunctionShortestExecutionTracePass,
            };
            use std::io::Read as _;
            let mod_spec = parse_program(&program);

            let mut stats = Stats::default();
            let mut sess = JitFuzzingSession::builder(mod_spec.clone())
                .feedback(FeedbackOptions {
                    live_funcs: true,
                    live_bbs: true,
                    live_edges: true,
                    func_shortest_trace: true,
                    edge_shortest_trace: true,
                    ..FeedbackOptions::nothing()
                })
                .instruction_limit(Some(instruction_limit))
                .build();
            sess.initialize(&mut stats);

            let mut child = std::process::Command::new(generator)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let stdout = child.stdout.as_mut().unwrap();

            fn calculate_score(sess: &JitFuzzingSession) -> f32 {
                let funcs = sess.get_pass::<FunctionCoveragePass>().count_saved();
                let edges = sess.get_pass::<EdgeCoveragePass>().count_saved();
                let time_to_func = sess
                    .get_pass::<FunctionShortestExecutionTracePass>()
                    .coverage
                    .iter_saved()
                    .map(|(_func, &score)| 64. - (*score as f32 + 1.0).log2())
                    .sum::<f32>();
                let time_to_edge = sess
                    .get_pass::<EdgeShortestExecutionTracePass>()
                    .coverage
                    .iter_saved()
                    .map(|(_func, &score)| 64. - (*score as f32 + 1.0).log2())
                    .sum::<f32>();
                funcs as f32 * 10.0 + edges as f32 + time_to_func * 0.5 + time_to_edge * 0.1
            }

            let mut moving_score = 0.0;
            let mut stops = Vec::new();
            let mut buf = Vec::new();
            let mut rng = rand::rng();
            for i in 0..execs {
                let mut len = [0; 4];
                stdout.read_exact(&mut len).unwrap();
                let len = u32::from_le_bytes(len);
                buf.clear();
                buf.resize(len as usize, 0);
                stdout.read_exact(&mut buf).unwrap();

                if len == 0 {
                    continue;
                }

                let mut restore_byte = None;
                for i in 0..simple_mutations_per_exec + 1 {
                    if let Some((pos, c)) = restore_byte.take() {
                        buf[pos] = c;
                    }
                    let res = sess.run_reusable(&buf, false, &mut stats);
                    res.expect_ok();
                    if res.novel_coverage {
                        res.print_cov_update(&sess, i);
                        // eprintln!("[{:05}] novel coverage {:?}", i, res.novel_coverage_passes);
                    }

                    if simple_mutations_per_exec > 0 {
                        let pos = rng.random_range(0..buf.len());
                        restore_byte = Some((pos, buf[pos]));
                        buf[pos] = rng.random();
                    }
                }

                if i.is_power_of_two() && i >= 512 {
                    let score = calculate_score(&sess);
                    if moving_score == 0.0 {
                        moving_score = score;
                    } else {
                        moving_score = moving_score * 0.5 + score * 0.5;
                    }
                    dbg!(score);
                    stops.push(score);
                    // dbg!(score);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            moving_score = moving_score * 0.5 + calculate_score(&sess) * 0.5;
            dbg!(moving_score);
            println!("{moving_score}");

            if let Some(json_out_path) = json_out {
                let mut out_file = std::fs::File::create(json_out_path).unwrap();
                let log_obj = serde_json::json!({
                    "target": mod_spec.filename,
                    "score": moving_score,
                    "stops": stops,
                });
                let log_line = serde_json::to_string(&log_obj).unwrap();
                println!("{log_line}");
                out_file.write_all(log_line.as_bytes()).unwrap();
                out_file.write_all(b"\n").unwrap();
            }

            if let Some(out_path) = cov_html {
                #[cfg(feature = "reports")]
                crate::cli::cov_html::write_html_cov_report(mod_spec, &sess, &out_path);
                #[cfg(not(feature = "reports"))]
                let _ = out_path;
                #[cfg(not(feature = "reports"))]
                panic!("trying to write html report without 'reports' feature")
            }
        }
        Subcommand::DumpEmbeddedSources {
            program,
            output,
            no_prefix,
        } => {
            let mod_spec = parse_program(&program);
            let object = symbolic_debuginfo::Object::parse(&mod_spec.wasm_binary)
                .expect("failed to parse file");
            assert!(object.has_debug_info());
            assert!(object.has_sources());
            let debug_session = object.debug_session().expect("failed to process file");

            let mut files = debug_session
                .files()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            // make sure we keep the copies that contain source code information
            files.sort_by_key(|f| (f.abs_path_str(), f.source_str().is_none()));
            files.dedup_by_key(|f| f.abs_path_str());

            let mut filtered = 0;
            let mut total = 0;
            let mut done = 0;
            for file in files {
                let Some(source) = file.source_str() else {
                    continue;
                };
                total += 1;
                let path = file.abs_path_str();
                let mut path = PathBuf::from(path);
                if !no_prefix {
                    let mut components = path.iter().collect::<Vec<_>>();
                    if components.len() < 4
                        || components[0] != "/"
                        || components[1] != "projects"
                        || components[3] != "repo"
                    {
                        filtered += 1;
                        continue;
                    }
                    // strip /projects/*/repo/
                    components.drain(1..4);
                    path = components.iter().collect();
                }
                let mut output_path = output.clone();
                output_path.push(path.strip_prefix("/").unwrap());
                std::fs::create_dir_all(output_path.parent().unwrap()).unwrap();
                std::fs::write(output_path, source.as_bytes()).unwrap();
                done += 1;
            }

            println!("Wrote {done} files to {output:?}.");
            if filtered > 0 {
                println!(
                    "Note: skipped {filtered} out of {total} files embedded in the debug info"
                );
            }
        }
        #[cfg(feature = "reports")]
        Subcommand::CorpusBlame {
            program,
            corpus,
            file: file_filter,
        } => {
            use crate::HashMap;
            let mod_spec = parse_program(&program);
            let mut corpus_entries = Vec::new();
            for entry in std::fs::read_dir(corpus).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let input = std::fs::read(&path).unwrap();
                corpus_entries.push((path, input));
            }
            // Prefer smaller inputs
            corpus_entries.sort_by_key(|(_, inp)| inp.len());

            let mut stats = Stats::default();
            let mut sess = JitFuzzingSession::builder(mod_spec.clone())
                .feedback(FeedbackOptions {
                    live_bbs: true,
                    ..FeedbackOptions::nothing()
                })
                .build();
            sess.initialize(&mut stats);
            struct Blame {
                map: HashMap<(usize, usize), usize>,
                inputs: Vec<String>,
                files: Vec<String>,
            }
            fn blame(report_info: &cov_html::ReportInfo, input: &str, blame: &mut Blame) {
                let inp_idx = blame.inputs.len();
                blame.inputs.push(input.to_string());
                for (file_idx, file) in report_info.files.iter().enumerate() {
                    for line_idx in file.line_coverage.covered.iter_ones() {
                        let key = (file_idx, line_idx);
                        blame.map.entry(key).or_insert(inp_idx);
                    }
                }
            }

            print!("blaming <init>\r");
            sess.run(b"YELLOW SUBMARINE", &mut stats).expect_ok();
            let mut report_info = cov_html::ReportInfo::new(mod_spec).unwrap();
            report_info.process_line_coverage(&sess);
            let mut res = Blame {
                map: HashMap::default(),
                inputs: Vec::new(),
                files: report_info.files.iter().map(|f| f.path.clone()).collect(),
            };
            blame(&report_info, "<init>", &mut res);

            let total = corpus_entries.len();
            for (i, (path, input)) in corpus_entries.into_iter().enumerate() {
                print!("[{i}/{total}] blaming {path:?}: run                           \r");
                sess.run(&input, &mut stats).expect_ok();
                print!("[{i}/{total}] blaming {path:?}: process                       \r");
                report_info.process_line_coverage_online(&sess);
                print!("[{i}/{total}] blaming {path:?}: blame                         \r");
                blame(&report_info, &path.to_string_lossy(), &mut res);
            }

            for (file_idx, file) in res.files.iter().enumerate() {
                if let Some(file_filter) = &file_filter
                    && !file.contains(file_filter)
                {
                    continue;
                }
                let mut blame_lines = res
                    .map
                    .iter()
                    .filter(|(k, _)| k.0 == file_idx)
                    .map(|((_, line), inp)| (line, inp))
                    .collect::<Vec<_>>();
                blame_lines.sort();
                for (line, inp) in blame_lines {
                    println!("[{}:{}] {}", file, line, res.inputs[*inp]);
                }
            }
        }
        Subcommand::CovDelta { program, a, b } => {
            fn flatten_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
                let mut inputs = Vec::new();
                for path in paths {
                    if path.is_dir() {
                        for entry in std::fs::read_dir(path).unwrap() {
                            let entry = entry.unwrap();
                            let path = entry.path();
                            inputs.push(path);
                        }
                    } else {
                        inputs.push(path.clone());
                    }
                }
                inputs.sort();
                inputs
            }
            let mut sess = JitFuzzingSession::builder(parse_program(&program))
                .feedback(FeedbackOptions::minimal_code_coverage())
                .build();
            let mut covs = Vec::new();
            for set in [a, b] {
                let set = flatten_paths(&set);
                let mut stats = Stats::default();
                sess.reset_pass_coverage();
                sess.initialize(&mut stats);
                println!("Running {} inputs ...", set.len());
                for (i, path) in set.iter().enumerate() {
                    print!("[{i}/{}]\r", set.len());
                    let input = std::fs::read(path).unwrap();
                    let _ = sess.run(&input, &mut stats);
                }
                covs.push(sess.get_pass::<EdgeCoveragePass>().coverage.entries.clone());
            }
            println!("Edge Coverage Stats:");
            println!("A: {}", covs[0].count_ones());
            println!("B: {}", covs[1].count_ones());
            println!("A n B: {}", covs[0].count_ones() & covs[1].count_ones());
            println!("A u B: {}", covs[0].count_ones() | covs[1].count_ones());
            println!("A - B: {}", covs[0].count_ones() & !covs[1].count_ones());
            println!("B - A: {}", covs[1].count_ones() & !covs[0].count_ones());
            println!("A ^ B: {}", covs[0].count_ones() ^ covs[1].count_ones());
        }
    }
}
