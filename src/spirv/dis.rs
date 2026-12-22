//! SPIR-V textual disassembly for core shader instructions.

use crate::error::{QuarryError, Result};
use crate::spirv::parser::{Function, Instruction, SpirvModule};

pub fn find_function(module: &SpirvModule, name: &str) -> Result<u32> {
    module
        .entry_points
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.function_id)
        .or_else(|| {
            module
                .names
                .iter()
                .find(|(_, candidate)| candidate == name)
                .map(|(id, _)| *id)
        })
        .ok_or_else(|| QuarryError(format!("SPIR-V function not found: {name}")))
}

pub fn decode_function(module: &SpirvModule, function_id: u32) -> Result<String> {
    let function = module
        .function(function_id)
        .ok_or_else(|| QuarryError(format!("SPIR-V function id %{function_id} not found")))?;
    let mut output =
        String::with_capacity((function.last_instruction - function.first_instruction + 1) * 48);
    for instruction in &module.instructions[function.first_instruction..=function.last_instruction]
    {
        render_instruction_into(module.operands(instruction), instruction, &mut output);
    }
    Ok(output)
}

/// Names for the arithmetic opcodes 128..=148, indexed by `opcode - 128`.
/// Opcodes 149 and 150 are unassigned and render as `OpUnknown`, matching
/// [`opcode_name`].
const ARITHMETIC_NAMES: [&str; 21] = [
    "OpIAdd",
    "OpFAdd",
    "OpISub",
    "OpFSub",
    "OpIMul",
    "OpFMul",
    "OpUDiv",
    "OpSDiv",
    "OpFDiv",
    "OpUMod",
    "OpSRem",
    "OpSMod",
    "OpFRem",
    "OpFMod",
    "OpVectorTimesScalar",
    "OpMatrixTimesScalar",
    "OpVectorTimesMatrix",
    "OpMatrixTimesVector",
    "OpMatrixTimesMatrix",
    "OpOuterProduct",
    "OpDot",
];

/// Appends `value` in decimal without going through `core::fmt`.
fn push_u32(output: &mut String, value: u32) {
    let mut digits = [0u8; 10];
    let mut end = digits.len();
    let mut rest = value;
    loop {
        end -= 1;
        digits[end] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    output.push_str(std::str::from_utf8(&digits[end..]).unwrap_or("?"));
}

fn render_instruction_into(operands: &[u32], instruction: &Instruction, output: &mut String) {
    match instruction.opcode {
        128..=150 => {
            let name = match instruction.opcode {
                128..=148 => ARITHMETIC_NAMES[instruction.opcode as usize - 128],
                _ => "OpUnknown",
            };
            output.push('%');
            push_u32(output, operands[1]);
            output.push_str(" = ");
            output.push_str(name);
            output.push_str(" %");
            push_u32(output, operands[0]);
            output.push_str(" %");
            push_u32(output, operands[2]);
            output.push_str(" %");
            push_u32(output, operands[3]);
            output.push('\n');
        }
        61 => {
            output.push('%');
            push_u32(output, operands[1]);
            output.push_str(" = OpLoad %");
            push_u32(output, operands[0]);
            output.push_str(" %");
            push_u32(output, operands[2]);
            output.push('\n');
        }
        62 => {
            output.push_str("OpStore %");
            push_u32(output, operands[0]);
            output.push_str(" %");
            push_u32(output, operands[1]);
            output.push('\n');
        }
        248 => {
            output.push('%');
            push_u32(output, operands[0]);
            output.push_str(" = OpLabel\n");
        }
        59 => {
            output.push('%');
            push_u32(output, operands[1]);
            output.push_str(" = OpVariable %");
            push_u32(output, operands[0]);
            output.push(' ');
            output.push_str(storage_class(operands[2]));
            if let Some(initializer) = operands.get(3) {
                output.push_str(" %");
                push_u32(output, *initializer);
            }
            output.push('\n');
        }
        57 => {
            output.push('%');
            push_u32(output, operands[1]);
            output.push_str(" = OpFunctionCall %");
            push_u32(output, operands[0]);
            output.push_str(" %");
            push_u32(output, operands[2]);
            for argument in &operands[3..] {
                output.push_str(" %");
                push_u32(output, *argument);
            }
            output.push('\n');
        }
        54 => {
            output.push('%');
            push_u32(output, operands[1]);
            output.push_str(" = OpFunction %");
            push_u32(output, operands[0]);
            output.push(' ');
            output.push_str(&function_control(operands[2]));
            output.push_str(" %");
            push_u32(output, operands[3]);
            output.push('\n');
        }
        55 => {
            output.push('%');
            push_u32(output, operands[1]);
            output.push_str(" = OpFunctionParameter %");
            push_u32(output, operands[0]);
            output.push('\n');
        }
        56 => output.push_str("OpFunctionEnd\n"),
        252 => output.push_str("OpKill\n"),
        253 => output.push_str("OpReturn\n"),
        255 => output.push_str("OpUnreachable\n"),
        254 => {
            if let Some(value) = operands.first() {
                output.push_str("OpReturnValue %");
                push_u32(output, *value);
                output.push('\n');
            } else {
                output.push_str("OpReturnValue\n");
            }
        }
        _ => {
            output.push_str(&render_instruction(operands, instruction));
            output.push('\n');
        }
    }
}

pub fn render_instruction(operands: &[u32], instruction: &Instruction) -> String {
    let name = opcode_name(instruction.opcode);
    let custom = match instruction.opcode {
        5 => format!("%{} {}", operands[0], parse_string(&operands[1..])),
        15 => format!(
            "{} %{} \"{}\"",
            execution_model(operands[0]),
            operands[1],
            parse_string(&operands[2..])
        ),
        16 => format!("%{} {}", operands[0], execution_mode(operands)),
        19..=39 => operands[1..]
            .iter()
            .map(|w| w.to_string())
            .collect::<Vec<_>>()
            .join(" "),
        41..=51 => format!(
            "%{} {}",
            operands[0],
            operands[2..]
                .iter()
                .map(|w| w.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        ),
        54 => format!(
            "%{} {} %{}",
            operands[0],
            function_control(operands[2]),
            operands[3]
        ),
        55 => format!("%{}", operands[0]),
        56 | 252 | 253 | 255 => String::new(),
        57 => format!(
            "%{} %{} {}",
            operands[0],
            operands[2],
            operands[3..]
                .iter()
                .map(|id| format!("%{id}"))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        59 => format!(
            "%{} {} {}",
            operands[0],
            storage_class(operands[2]),
            operands
                .get(3)
                .map(|id| format!("%{id}"))
                .unwrap_or_default()
        ),
        61 => format!("%{} %{}", operands[0], operands[2]),
        62 => format!("%{} %{}", operands[0], operands[1]),
        128..=150 => format!("%{} %{} %{}", operands[0], operands[2], operands[3]),
        248 => String::new(),
        249 => format!("%{}", operands[0]),
        250 => format!("%{} %{} %{}", operands[0], operands[1], operands[2]),
        254 => operands
            .first()
            .map_or_else(String::new, |id| format!("%{id}")),
        _ => operands
            .iter()
            .map(|w| w.to_string())
            .collect::<Vec<_>>()
            .join(" "),
    };
    let result = instruction
        .result_id
        .map_or_else(String::new, |id| format!("%{id} = "));
    if matches!(
        instruction.opcode,
        19..=39 | 41..=51 | 54 | 55 | 57 | 59 | 61 | 128..=150 | 248
    ) {
        format!("{result}{name} {custom}").trim_end().to_string()
    } else {
        format!("{name} {custom}").trim_end().to_string()
    }
}

fn parse_string(words: &[u32]) -> String {
    let mut bytes = Vec::new();
    for word in words {
        for byte in word.to_le_bytes() {
            if byte == 0 {
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            bytes.push(byte);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn execution_model(model: u32) -> &'static str {
    match model {
        0 => "Vertex",
        1 => "TessellationControl",
        2 => "TessellationEvaluation",
        3 => "Geometry",
        4 => "Fragment",
        5 => "GLCompute",
        6 => "Kernel",
        _ => "Unknown",
    }
}

fn execution_mode(words: &[u32]) -> String {
    match words.get(1) {
        Some(7) => format!("LocalSize {} {} {}", words[2], words[3], words[4]),
        Some(mode) => format!("ExecutionMode {mode}"),
        None => String::new(),
    }
}

fn function_control(control: u32) -> String {
    let mut names = Vec::new();
    if control & 1 != 0 {
        names.push("Inline");
    }
    if control & 2 != 0 {
        names.push("DontInline");
    }
    if control & 4 != 0 {
        names.push("Pure");
    }
    if control & 8 != 0 {
        names.push("Const");
    }
    if names.is_empty() {
        "None".into()
    } else {
        names.join("|")
    }
}

fn storage_class(class: u32) -> &'static str {
    match class {
        0 => "UniformConstant",
        1 => "Input",
        2 => "Uniform",
        3 => "Output",
        4 => "Workgroup",
        5 => "CrossWorkgroup",
        6 => "Private",
        7 => "Function",
        8 => "Generic",
        9 => "PushConstant",
        10 => "AtomicCounter",
        11 => "Image",
        12 => "StorageBuffer",
        _ => "Unknown",
    }
}

pub fn opcode_name(opcode: u16) -> &'static str {
    const NAMES: &[(u16, &str)] = &[
        (0, "OpNop"),
        (1, "OpUndef"),
        (2, "OpSourceContinued"),
        (3, "OpSource"),
        (4, "OpSourceExtension"),
        (5, "OpName"),
        (6, "OpMemberName"),
        (7, "OpString"),
        (8, "OpLine"),
        (10, "OpExtension"),
        (11, "OpExtInstImport"),
        (12, "OpExtInst"),
        (14, "OpMemoryModel"),
        (15, "OpEntryPoint"),
        (16, "OpExecutionMode"),
        (17, "OpCapability"),
        (19, "OpTypeVoid"),
        (20, "OpTypeBool"),
        (21, "OpTypeInt"),
        (22, "OpTypeFloat"),
        (23, "OpTypeVector"),
        (24, "OpTypeMatrix"),
        (25, "OpTypeImage"),
        (26, "OpTypeSampler"),
        (27, "OpTypeSampledImage"),
        (28, "OpTypeArray"),
        (29, "OpTypeRuntimeArray"),
        (30, "OpTypeStruct"),
        (31, "OpTypeOpaque"),
        (32, "OpTypePointer"),
        (33, "OpTypeFunction"),
        (34, "OpTypeEvent"),
        (35, "OpTypeDeviceEvent"),
        (36, "OpTypeReserveId"),
        (37, "OpTypeQueue"),
        (38, "OpTypePipe"),
        (39, "OpTypeForwardPointer"),
        // Opcode 40 is an unused gap in the spec; constants start at 41.
        (41, "OpConstantTrue"),
        (42, "OpConstantFalse"),
        (43, "OpConstant"),
        (44, "OpConstantComposite"),
        (45, "OpConstantSampler"),
        (46, "OpConstantNull"),
        (47, "OpSpecConstantTrue"),
        (48, "OpSpecConstantFalse"),
        (49, "OpSpecConstant"),
        (50, "OpSpecConstantComposite"),
        (51, "OpSpecConstantOp"),
        (54, "OpFunction"),
        (55, "OpFunctionParameter"),
        (56, "OpFunctionEnd"),
        (57, "OpFunctionCall"),
        (59, "OpVariable"),
        (60, "OpImageTexelPointer"),
        (61, "OpLoad"),
        (62, "OpStore"),
        (63, "OpCopyMemory"),
        (64, "OpCopyObject"),
        (65, "OpSampledImage"),
        (71, "OpDecorate"),
        (72, "OpMemberDecorate"),
        (73, "OpDecorationGroup"),
        (74, "OpGroupDecorate"),
        (75, "OpGroupMemberDecorate"),
        (77, "OpCompositeExtract"),
        (78, "OpCompositeInsert"),
        (79, "OpVectorShuffle"),
        (80, "OpCompositeConstruct"),
        (81, "OpTranspose"),
        (126, "OpSNegate"),
        (127, "OpFNegate"),
        (128, "OpIAdd"),
        (129, "OpFAdd"),
        (130, "OpISub"),
        (131, "OpFSub"),
        (132, "OpIMul"),
        (133, "OpFMul"),
        (134, "OpUDiv"),
        (135, "OpSDiv"),
        (136, "OpFDiv"),
        (137, "OpUMod"),
        (138, "OpSRem"),
        (139, "OpSMod"),
        (140, "OpFRem"),
        (141, "OpFMod"),
        (142, "OpVectorTimesScalar"),
        (143, "OpMatrixTimesScalar"),
        (144, "OpVectorTimesMatrix"),
        (145, "OpMatrixTimesVector"),
        (146, "OpMatrixTimesMatrix"),
        (147, "OpOuterProduct"),
        (148, "OpDot"),
        (154, "OpAny"),
        (155, "OpAll"),
        (156, "OpIsNan"),
        (157, "OpIsInf"),
        (164, "OpLogicalEqual"),
        (165, "OpLogicalNotEqual"),
        (166, "OpLogicalOr"),
        (167, "OpLogicalAnd"),
        (168, "OpLogicalNot"),
        (169, "OpSelect"),
        (170, "OpIEqual"),
        (171, "OpINotEqual"),
        (172, "OpUGreaterThan"),
        (173, "OpSGreaterThan"),
        (174, "OpUGreaterThanEqual"),
        (175, "OpSGreaterThanEqual"),
        (176, "OpULessThan"),
        (177, "OpSLessThan"),
        (178, "OpULessThanEqual"),
        (179, "OpSLessThanEqual"),
        (245, "OpPhi"),
        (246, "OpLoopMerge"),
        (247, "OpSelectionMerge"),
        (248, "OpLabel"),
        (249, "OpBranch"),
        (250, "OpBranchConditional"),
        (251, "OpSwitch"),
        (252, "OpKill"),
        (253, "OpReturn"),
        (254, "OpReturnValue"),
        (255, "OpUnreachable"),
    ];
    NAMES
        .iter()
        .find(|(op, _)| *op == opcode)
        .map_or("OpUnknown", |(_, name)| name)
}

#[allow(dead_code)]
fn _function_shape(function: &Function) -> (u32, u32, u32) {
    (
        function.id,
        function.return_type_id,
        function.function_type_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_spirv_spec_for_fixture_opcodes() {
        assert_eq!(opcode_name(43), "OpConstant");
        assert_eq!(opcode_name(42), "OpConstantFalse");
        assert_eq!(opcode_name(54), "OpFunction");
        assert_eq!(opcode_name(57), "OpFunctionCall");
        assert_eq!(opcode_name(132), "OpIMul");
        assert_eq!(opcode_name(254), "OpReturnValue");
    }
}
