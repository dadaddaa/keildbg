//! VSET / EXECCMD 编解码与 UVSOCK 基础显示辅助。
//! 仅依赖 std 与 serde_json，报文布局对齐 mdkdebug/uvsock.py。

use serde_json::{json, Value};

pub const UV_STATUS_SUCCESS: u32 = 0;
pub const UV_STATUS_NOT_DEBUGGING: u32 = 6;
pub const UV_STATUS_INVALID_NAME: u32 = 8;
pub const UV_STATUS_NOT_FOUND: u32 = 9;
pub const UV_STATUS_TARGET_EXECUTING: u32 = 11;
pub const UV_STATUS_TARGET_STOPPED: u32 = 12;
pub const UV_STATUS_PARSE_ERROR: u32 = 13;

pub const UV_GEN_GET_VERSION: u32 = 0x0001;
pub const UV_DBG_STATUS: u32 = 0x2004;
pub const UV_DBG_CALC_EXPRESSION: u32 = 0x200A;
pub const UV_DBG_MEM_READ: u32 = 0x200B;
pub const UV_DBG_EXEC_CMD: u32 = 0x2020;

/// SSTR 固定缓冲区 char szStr[256]：sizeof(<ident>) 包装占 8 字节，预留 1 字节 NUL。
pub const MAX_IDENTIFIER_LEN: usize = 255 - 8;

#[derive(Debug, Clone, PartialEq)]
pub struct VsetValue {
    pub type_name: String,
    pub value: Value,
    pub value_raw: String,
    pub scalar: bool,
}

#[derive(Clone, Copy, Debug)]
enum ScalarKind {
    U8,
    U16,
    U32,
    U64,
    I16,
    I32,
    I64,
    Char,
    F32,
    F64,
}

pub fn hex_lower(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn to_ascii(data: &[u8]) -> String {
    data.iter()
        .map(|&b| {
            if (32..=126).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

pub fn uv_status_text(status: u32) -> String {
    let s = match status {
        0 => "成功",
        1 => "失败",
        2 => "没有打开工程",
        3 => "写保护",
        4 => "没有目标",
        5 => "没有工具链",
        6 => "未处于调试状态",
        7 => "已存在",
        8 => "非法名称",
        9 => "未找到",
        10 => "正在调试",
        11 => "目标正在运行",
        12 => "目标已停止",
        13 => "表达式解析错误",
        14 => "越界",
        15 => "断点已取消",
        16 => "断点地址非法",
        17 => "断点不支持",
        18 => "断点设置失败",
        19 => "断点重复定义",
        20 => "断点已禁用",
        21 => "断点已启用",
        22 => "断点已创建",
        23 => "断点已删除",
        24 => "断点未找到",
        25 => "编译成功(有警告)",
        26 => "编译失败",
        27 => "编译取消",
        28 => "不支持",
        29 => "超时",
        30 => "意外消息",
        31 => "校验失败",
        32 => "无地址映射",
        33 => "信息",
        34 => "无内存访问权限",
        35 => "正在下载 Flash",
        36 => "正在编译",
        37 => "硬件调试",
        38 => "仿真器调试",
        39 => "缓冲区过小",
        40 => "事件追踪失败",
        _ => return format!("未知状态({})", status),
    };
    s.to_string()
}

pub fn value_as_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
}

fn json_float(v: f64) -> Value {
    serde_json::Number::from_f64(v)
        .map(Value::Number)
        .unwrap_or_else(|| Value::String(v.to_string()))
}

/// 与 uvsock.VSET.pack 一致：vType(4, VTT_void=0) + union(8, 0) + nLen(4, 不含 NUL) + 字节。
pub fn pack_vset(expr: &str) -> Vec<u8> {
    let bytes = expr.as_bytes();
    let mut out = Vec::with_capacity(16 + bytes.len());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

/// 与 uvsock.EXECCMD.pack 一致：flags(4) + reserved(28) + nLen(4, 含 NUL) + szStr[256]。
pub fn pack_exec_cmd(command: &str) -> Vec<u8> {
    let mut out = vec![0u8; 292];
    let mut cmd_bytes = command.as_bytes().to_vec();
    if cmd_bytes.len() >= 256 {
        cmd_bytes.truncate(255);
    }
    let nlen = cmd_bytes.len() + 1;
    out[32..36].copy_from_slice(&(nlen as i32).to_le_bytes());
    out[36..36 + cmd_bytes.len()].copy_from_slice(&cmd_bytes);
    out
}

/// TVAL 头固定为 vType(4) + union(8)，随后 SSTR.nLen(4) + 字符串，共至少 16 字节头。
fn parse_sstr_name(data: &[u8]) -> Result<String, String> {
    const OFF: usize = 12;
    if data.len() < OFF + 4 {
        return Err(format!(
            "VSET 头不完整：至少需 16 字节（vType+union+nLen），实收 {} 字节",
            data.len()
        ));
    }
    let nlen = i32::from_le_bytes([data[OFF], data[OFF + 1], data[OFF + 2], data[OFF + 3]]);
    if nlen < 0 {
        return Err(format!("VSET SSTR.nLen 为负数：{nlen}"));
    }
    let start = OFF + 4;
    let len = nlen as usize;
    if start.saturating_add(len) > data.len() {
        return Err(format!(
            "VSET SSTR 长度越界：nLen={nlen}，剩余字节仅 {}",
            data.len() - start
        ));
    }
    let end = start + len;
    Ok(String::from_utf8_lossy(&data[start..end])
        .trim_end_matches('\0')
        .to_string())
}

/// 严格解析 VSET：完整 16 字节头、合法 nLen、非 void 已知类型、载荷字节数足够。
pub fn parse_vset(data: &[u8]) -> Result<VsetValue, String> {
    if data.len() < 16 {
        return Err(format!(
            "VSET 数据过短：完整头需至少 16 字节，实收 {} 字节",
            data.len()
        ));
    }
    let val_type = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if val_type == 0 {
        return Err("拒绝 VTT_void(0) 类型响应，避免将无效 union 当数值".to_string());
    }
    let value_raw = parse_sstr_name(data)?;
    let (type_name, width, kind_opt): (&str, usize, Option<ScalarKind>) = match val_type {
        1 => ("bit", 4, Some(ScalarKind::U32)),
        2 => ("char", 1, Some(ScalarKind::Char)),
        3 => ("unsigned char", 1, Some(ScalarKind::U8)),
        4 => ("int", 4, Some(ScalarKind::I32)),
        5 => ("unsigned int", 4, Some(ScalarKind::U32)),
        6 => ("short", 2, Some(ScalarKind::I16)),
        7 => ("unsigned short", 2, Some(ScalarKind::U16)),
        8 => ("long", 4, Some(ScalarKind::I32)),
        9 => ("unsigned long", 4, Some(ScalarKind::U32)),
        10 => ("float", 4, Some(ScalarKind::F32)),
        11 => ("double", 8, Some(ScalarKind::F64)),
        12 => ("pointer", 4, Some(ScalarKind::U32)),
        13 => ("union", 0, None),
        14 => ("struct", 0, None),
        15 => ("function", 0, None),
        16 => ("string", 0, None),
        17 => ("enum", 0, None),
        18 => ("bitfield", 0, None),
        19 => ("int64", 8, Some(ScalarKind::I64)),
        20 => ("uint64", 8, Some(ScalarKind::U64)),
        other => return Err(format!("未知 VSET 类型码 {}", other)),
    };

    let Some(kind) = kind_opt else {
        return Ok(VsetValue {
            type_name: type_name.to_string(),
            value: Value::Null,
            value_raw,
            scalar: false,
        });
    };

    let need = 4 + width;
    if data.len() < need {
        return Err(format!(
            "VSET 数据不完整：类型 {} ({}) 需至少 {} 字节，实收 {} 字节",
            val_type,
            type_name,
            need,
            data.len()
        ));
    }
    let b = &data[4..4 + width];
    let value = match kind {
        ScalarKind::U8 => json!(b[0]),
        ScalarKind::U16 => json!(u16::from_le_bytes([b[0], b[1]])),
        ScalarKind::U32 => json!(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        ScalarKind::U64 => {
            json!(u64::from_le_bytes(b.try_into().expect("width checked")))
        }
        ScalarKind::I16 => json!(i16::from_le_bytes([b[0], b[1]])),
        ScalarKind::I32 => {
            json!(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        ScalarKind::I64 => {
            json!(i64::from_le_bytes(b.try_into().expect("width checked")))
        }
        ScalarKind::Char => Value::String((b[0] as char).to_string()),
        ScalarKind::F32 => json_float(f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64),
        ScalarKind::F64 => json_float(f64::from_le_bytes(b.try_into().expect("width checked"))),
    };
    Ok(VsetValue {
        type_name: type_name.to_string(),
        value,
        value_raw,
        scalar: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_vset(val_type: u32, raw: &[u8], name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&val_type.to_le_bytes());
        let mut union = [0u8; 8];
        let n = raw.len().min(8);
        union[..n].copy_from_slice(&raw[..n]);
        out.extend_from_slice(&union);
        out.extend_from_slice(&(name.len() as i32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out
    }

    #[test]
    fn pack_vset_matches_python_layout() {
        let p = pack_vset("v1");
        assert_eq!(p.len(), 18);
        assert_eq!(&p[0..4], &0i32.to_le_bytes());
        assert_eq!(&p[4..12], &[0u8; 8]);
        assert_eq!(&p[12..16], &2i32.to_le_bytes());
        assert_eq!(&p[16..18], b"v1");
    }

    #[test]
    fn pack_exec_cmd_is_fixed_292_bytes() {
        let p = pack_exec_cmd("BL");
        assert_eq!(p.len(), 292);
        assert_eq!(&p[0..32], &[0u8; 32]);
        assert_eq!(&p[32..36], &3i32.to_le_bytes());
        assert_eq!(&p[36..40], b"BL\0\0");
        assert!(p[40..].iter().all(|&b| b == 0));
    }

    #[test]
    fn parse_scalar_types_and_names() {
        let d = make_vset(4, &(-123i32).to_le_bytes(), "v0");
        let v = parse_vset(&d).unwrap();
        assert_eq!(v.value, json!(-123));
        assert_eq!(v.type_name, "int");
        assert_eq!(v.value_raw, "v0");
        assert!(v.scalar);

        let d = make_vset(5, &0xDEADBEEFu32.to_le_bytes(), "v1");
        let v = parse_vset(&d).unwrap();
        assert_eq!(value_as_u64(&v.value), Some(0xDEADBEEF));

        let d = make_vset(10, &3.5f32.to_le_bytes(), "f");
        let v = parse_vset(&d).unwrap();
        assert_eq!(v.value.as_f64(), Some(3.5));

        let d = make_vset(6, &(-7i16).to_le_bytes(), "s");
        assert_eq!(parse_vset(&d).unwrap().value, json!(-7));

        let d = make_vset(3, &[0xAB], "c");
        assert_eq!(parse_vset(&d).unwrap().value, json!(0xABu32));

        let d = make_vset(2, b"Z", "ch");
        assert_eq!(parse_vset(&d).unwrap().value, json!("Z"));

        let d = make_vset(19, &(-9000000000i64).to_le_bytes(), "i64");
        assert_eq!(parse_vset(&d).unwrap().value, json!(-9000000000i64));
    }

    #[test]
    fn parse_rejects_short_and_unknown() {
        assert!(parse_vset(&[]).is_err());
        assert!(parse_vset(&[0u8; 7]).is_err());
        assert!(parse_vset(&[0u8; 8]).is_err());
        assert!(parse_vset(&[0u8; 15]).is_err());
        let mut v64_short = 20u32.to_le_bytes().to_vec();
        v64_short.extend_from_slice(&[0u8; 10]);
        assert!(parse_vset(&v64_short).is_err());
        let unk = make_vset(99, &[0u8; 8], "");
        assert!(parse_vset(&unk).is_err());
        assert!(parse_vset(&[0u8; 16]).is_err());
    }

    #[test]
    fn truncated_name_bytes_are_rejected() {
        let mut d = make_vset(5, &1u32.to_le_bytes(), "abcd");
        d.truncate(d.len() - 1);
        assert!(parse_vset(&d).is_err());
    }

    #[test]
    fn composite_types_have_null_value_and_need_memory() {
        let d = make_vset(14, &[0u8; 8], "");
        let v = parse_vset(&d).unwrap();
        assert!(!v.scalar);
        assert_eq!(v.value, Value::Null);
        assert_eq!(v.type_name, "struct");
    }

    #[test]
    fn sstr_name_rejects_oob_and_negative_nlen() {
        let mut d = make_vset(5, &1u32.to_le_bytes(), "ab");
        d[12..16].copy_from_slice(&1000i32.to_le_bytes());
        assert!(parse_vset(&d).is_err());
        d[12..16].copy_from_slice(&(-5i32).to_le_bytes());
        assert!(parse_vset(&d).is_err());
        d[12..16].copy_from_slice(&3i32.to_le_bytes());
        assert!(parse_vset(&d).is_err());
        d[12..16].copy_from_slice(&2i32.to_le_bytes());
        assert_eq!(parse_vset(&d).unwrap().value_raw, "ab");
    }

    #[test]
    fn hex_ascii_and_status_text() {
        assert_eq!(hex_lower(&[0x00, 0xab, 0xFF]), "00abff");
        assert_eq!(to_ascii(&[0x20, 0x7e, 0x1f, 0x7f, b'A']), " ~..A");
        assert_eq!(uv_status_text(1), "失败");
        assert_eq!(uv_status_text(6), "未处于调试状态");
        assert_eq!(uv_status_text(99), "未知状态(99)");
    }
}
