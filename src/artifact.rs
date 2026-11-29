//! A JS codec's artifact: a small core-WASM module that carries the codec's
//! QuickJS bytecode as a passive data segment and imports the shared engine,
//! Javy's dynamic-linking layout (Javy's generated module copies its bytecode
//! into the plugin with `memory.init` and calls the plugin with it). Ours
//! calls `pulzr_load`, which evaluates a global script, where Javy's `invoke`
//! evaluates an ES module.
//!
//! javy-codegen is not used because its dynamic module calls Javy's plugin
//! interface (`invoke`, ES-module semantics); the module itself is a dozen
//! instructions, written here with wasm-encoder.
//!
//!   (import "pulzr:js-engine/v1" "memory" (memory 0))
//!   (import "pulzr:js-engine/v1" "pulzr_alloc" (func (param i32) (result i32)))
//!   (import "pulzr:js-engine/v1" "pulzr_load" (func (param i32 i32 i32 i32) (result i32)))
//!   (func (export "pulzr_codec_load") (param $mem_limit i32) (result i32) ...)
//!   (data passive <bytecode>)
//!   (@custom "pulzr-codec" {"abi":1,"kind":"js","engine":...,"buffer":...})

use wasm_encoder::{
    CodeSection, CustomSection, DataCountSection, DataSection, EntityType, ExportKind,
    ExportSection, Function, FunctionSection, ImportSection, Instruction, MemoryType, Module,
    TypeSection, ValType,
};

pub const ENGINE_NS: &str = "pulzr:js-engine/v1";
pub const LOAD_EXPORT: &str = "pulzr_codec_load";

pub fn js(bytecode: &[u8], buffer: bool, engine: &str) -> Vec<u8> {
    let len = bytecode.len() as i32;
    let mut m = Module::new();

    let mut types = TypeSection::new();
    types.ty().function([ValType::I32], [ValType::I32]);
    types.ty().function([ValType::I32; 4], [ValType::I32]);
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import(
        ENGINE_NS,
        "memory",
        EntityType::Memory(MemoryType {
            minimum: 0,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        }),
    );
    imports.import(ENGINE_NS, "pulzr_alloc", EntityType::Function(0));
    imports.import(ENGINE_NS, "pulzr_load", EntityType::Function(1));
    m.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(0);
    m.section(&funcs);

    let mut exports = ExportSection::new();
    exports.export(LOAD_EXPORT, ExportKind::Func, 2);
    m.section(&exports);

    m.section(&DataCountSection { count: 1 });

    let mut code = CodeSection::new();
    let mut f = Function::new([(1, ValType::I32)]);
    f.instruction(&Instruction::I32Const(len));
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::LocalSet(1));
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32Const(len));
    f.instruction(&Instruction::MemoryInit {
        mem: 0,
        data_index: 0,
    });
    f.instruction(&Instruction::DataDrop(0));
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Const(len));
    f.instruction(&Instruction::I32Const(buffer as i32));
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::Call(1));
    f.instruction(&Instruction::End);
    code.function(&f);
    m.section(&code);

    let mut data = DataSection::new();
    data.passive(bytecode.iter().copied());
    m.section(&data);

    let meta =
        serde_json::json!({"abi": 1, "kind": "js", "engine": engine, "buffer": buffer}).to_string();
    m.section(&CustomSection {
        name: "pulzr-codec".into(),
        data: meta.as_bytes().into(),
    });
    m.finish()
}

/// What a module says it is, from its `pulzr-codec` custom section.
pub fn meta(wasm: &[u8]) -> Option<serde_json::Value> {
    for payload in wasmparser::Parser::new(0).parse_all(wasm) {
        if let Ok(wasmparser::Payload::CustomSection(c)) = payload
            && c.name() == "pulzr-codec"
        {
            return serde_json::from_slice(c.data()).ok();
        }
    }
    None
}
