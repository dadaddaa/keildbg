//! 内存地址、长度、分块与 AMEM 响应校验。
//! 地址按旧版 Python int(s, 16) 十六进制语义；长度严格按十进制。

pub const MAX_MEM_READ: u32 = 1024 * 1024;
pub const CHUNK_SIZE: u32 = 16384;
pub const ADDRESS_SPACE_SIZE: u64 = 0x1_0000_0000;

#[derive(Debug, Clone, PartialEq)]
pub struct ChunkError {
    pub kind: &'static str,
    pub message: String,
    pub declared_len: Option<u32>,
    pub received_len: usize,
    pub resp_addr: Option<u64>,
    pub err_addr: Option<u64>,
    pub n_err: Option<u32>,
}

/// 旧版 _to_int(addr, 16) 语义：接受 0x/0X 前缀或纯十六进制数字；拒绝负数与 32 位溢出。
pub fn parse_hex_addr(s: &str) -> Result<u32, String> {
    let mut t = s.trim();
    if t.is_empty() {
        return Err("地址不能为空".to_string());
    }
    if let Some(rest) = t.strip_prefix('+') {
        t = rest.trim_start();
    }
    if t.starts_with('-') {
        return Err(format!("地址不能为负数: {s:?}"));
    }
    if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        t = rest;
    }
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("非法地址: {s:?}（地址用16进制，如 0x20000000）"));
    }
    let v = u64::from_str_radix(t, 16).map_err(|_| format!("地址超出可解析范围: {s:?}"))?;
    if v > u32::MAX as u64 {
        return Err(format!("地址 0x{v:X} 超出 32 位地址范围 (最大 0xFFFFFFFF)"));
    }
    Ok(v as u32)
}

/// 长度严格按十进制解析，范围 1..=1MiB。
pub fn parse_dec_len(s: &str) -> Result<u32, String> {
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("非法长度: {s:?}（长度用十进制正整数，如 32）"));
    }
    let v = t
        .parse::<u64>()
        .map_err(|_| format!("长度超出可解析范围: {s:?}"))?;
    if v == 0 {
        return Err("长度必须为正整数（>=1 字节）".to_string());
    }
    if v > MAX_MEM_READ as u64 {
        return Err(format!(
            "长度 {v} 超过单次上限 1MiB ({} 字节)",
            MAX_MEM_READ
        ));
    }
    Ok(v as u32)
}

pub fn validate_range(addr: u32, len: u32) -> Result<(), String> {
    if len == 0 {
        return Err("长度必须为正整数".to_string());
    }
    if len > MAX_MEM_READ {
        return Err(format!("长度 {len} 超过 1MiB 上限"));
    }
    let end_excl = addr as u64 + len as u64;
    if end_excl > ADDRESS_SPACE_SIZE {
        return Err(format!(
            "地址加长度溢出 32 位空间：0x{addr:08X} + {len} = 0x{end_excl:X} > 0x100000000"
        ));
    }
    Ok(())
}

/// AMEM.pack_read：nAddr(xU64 小端) + nBytes(UINT 小端)，共 12 字节。
pub fn pack_mem_read(addr: u32, n: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&(addr as u64).to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out
}

/// 严格校验 AMEM 响应：24 字节头、nErr==0、地址一致、声明与实际载荷长度均等于请求长度。
/// 任一不符即报错并携带期望/实收长度，绝不截断返回部分字节冒充完整成功。
pub fn parse_amem_chunk(
    resp: &[u8],
    expected_addr: u32,
    expected_len: u32,
) -> Result<Vec<u8>, ChunkError> {
    if resp.len() < 24 {
        let received = resp.len().saturating_sub(24);
        return Err(ChunkError {
            kind: "short_read",
            message: format!(
                "AMEM 响应过短：地址 0x{expected_addr:08X} 请求 {expected_len} 字节，\
                 AMEM 头至少需 24 字节，实收整个 payload {} 字节（实收数据 {received} 字节）",
                resp.len()
            ),
            declared_len: None,
            received_len: received,
            resp_addr: None,
            err_addr: None,
            n_err: None,
        });
    }

    let n_addr = u64::from_le_bytes(resp[0..8].try_into().expect("slice len 8"));
    let n_bytes = u32::from_le_bytes(resp[8..12].try_into().expect("slice len 4"));
    let err_addr = u64::from_le_bytes(resp[12..20].try_into().expect("slice len 8"));
    let n_err = u32::from_le_bytes(resp[20..24].try_into().expect("slice len 4"));
    let data_bytes = &resp[24..];
    let received_len = data_bytes.len();

    let ctx = format!(
        "块地址 0x{expected_addr:08X}：期望 {expected_len} 字节，\
         AMEM 声明 nBytes={n_bytes}，实收数据 {received_len} 字节"
    );

    if n_err != 0 {
        return Err(ChunkError {
            kind: "device_error",
            message: format!("内存设备报错 nErr={n_err} (ErrAddr=0x{err_addr:X})，{ctx}"),
            declared_len: Some(n_bytes),
            received_len,
            resp_addr: Some(n_addr),
            err_addr: Some(err_addr),
            n_err: Some(n_err),
        });
    }

    if n_addr != expected_addr as u64 {
        return Err(ChunkError {
            kind: "address_mismatch",
            message: format!(
                "内存响应地址不符：请求 0x{expected_addr:08X}，响应 nAddr=0x{n_addr:X}，{ctx}"
            ),
            declared_len: Some(n_bytes),
            received_len,
            resp_addr: Some(n_addr),
            err_addr: Some(err_addr),
            n_err: Some(n_err),
        });
    }

    if n_bytes != expected_len || received_len != expected_len as usize {
        let is_short = n_bytes < expected_len || received_len < expected_len as usize;
        let kind = if is_short {
            "short_read"
        } else {
            "length_mismatch"
        };
        let label = if is_short {
            "内存短读"
        } else {
            "内存长度不符"
        };
        return Err(ChunkError {
            kind,
            message: format!("{label}：{ctx}"),
            declared_len: Some(n_bytes),
            received_len,
            resp_addr: Some(n_addr),
            err_addr: Some(err_addr),
            n_err: Some(n_err),
        });
    }

    Ok(data_bytes.to_vec())
}

/// 按固定块大小计算分块计划（仅用于核对，主流程在 session 中流式逐块校验）。
#[cfg(test)]
fn chunk_plan(addr: u32, len: u32) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut off = 0u32;
    while off < len {
        let n = CHUNK_SIZE.min(len - off);
        out.push((addr + off, n));
        off += n;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amem(addr: u64, declared: u32, err_addr: u64, n_err: u32, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(24 + data.len());
        v.extend_from_slice(&addr.to_le_bytes());
        v.extend_from_slice(&declared.to_le_bytes());
        v.extend_from_slice(&err_addr.to_le_bytes());
        v.extend_from_slice(&n_err.to_le_bytes());
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn hex_addr_old_semantics() {
        assert_eq!(parse_hex_addr("0x20000000").unwrap(), 0x2000_0000);
        assert_eq!(parse_hex_addr("20000000").unwrap(), 0x2000_0000);
        assert_eq!(parse_hex_addr("0Xabcd").unwrap(), 0xABCD);
        assert_eq!(parse_hex_addr("  +0x10 ").unwrap(), 16);
        assert_eq!(parse_hex_addr("ffffffff").unwrap(), u32::MAX);
        for bad in [
            "",
            "0x",
            "ZZZ",
            "0xZZZZ",
            "-1",
            "0x-1",
            "0x100000000",
            "12 34",
        ] {
            assert!(parse_hex_addr(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn dec_len_rules() {
        assert_eq!(parse_dec_len("32").unwrap(), 32);
        assert_eq!(parse_dec_len("010").unwrap(), 10);
        assert_eq!(parse_dec_len("1048576").unwrap(), 1_048_576);
        for bad in [
            "",
            "0",
            "0x10",
            "-1",
            "+4",
            "1_024",
            "1048577",
            "99999999999999999999",
        ] {
            assert!(parse_dec_len(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn range_overflow_checks() {
        assert!(validate_range(0xFFFF_FFFF, 1).is_ok());
        assert!(validate_range(0xFFFF_FFF0, 16).is_ok());
        assert!(validate_range(0xFFFF_FFFF, 2).is_err());
        assert!(validate_range(0xFFFF_0000, 65537).is_err());
        assert!(validate_range(0x2000_0000, 1_048_576).is_ok());
    }

    #[test]
    fn chunk_plan_boundaries() {
        assert!(chunk_plan(0x2000_0000, 0).is_empty());
        let p = chunk_plan(0x2000_0000, 16385);
        assert_eq!(p, vec![(0x2000_0000, 16384), (0x2000_4000, 1)]);
        let max_p = chunk_plan(0x2000_0000, MAX_MEM_READ);
        assert_eq!(max_p.len(), 64);
        assert!(max_p.iter().all(|&(_, n)| n == CHUNK_SIZE));
    }

    #[test]
    fn pack_mem_read_12_bytes() {
        let p = pack_mem_read(0x2000_0010, 4);
        assert_eq!(p.len(), 12);
        assert_eq!(&p[0..8], &0x2000_0010u64.to_le_bytes());
        assert_eq!(&p[8..12], &4u32.to_le_bytes());
    }

    #[test]
    fn amem_rejects_all_fake_success_shapes() {
        // 正常
        let ok = amem(0x2000_0000, 4, 0, 0, &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(
            parse_amem_chunk(&ok, 0x2000_0000, 4).unwrap(),
            vec![0x44, 0x33, 0x22, 0x11]
        );

        // 声明 4 字节，实际只给 2 字节
        let short_payload = amem(0x2000_0000, 4, 0, 0, &[1, 2]);
        let e = parse_amem_chunk(&short_payload, 0x2000_0000, 4).unwrap_err();
        assert_eq!(e.kind, "short_read");
        assert_eq!(e.received_len, 2);

        // 声明本身只有 2 字节，实际 2 字节
        let short_declared = amem(0x2000_0000, 2, 0, 0, &[1, 2]);
        assert_eq!(
            parse_amem_chunk(&short_declared, 0x2000_0000, 4)
                .unwrap_err()
                .kind,
            "short_read"
        );

        // status 成功但 nErr 非零（即使字节数够）
        let dev_err = amem(0x2000_0000, 4, 0x2000_0002, 7, &[1, 2, 3, 4]);
        let e = parse_amem_chunk(&dev_err, 0x2000_0000, 4).unwrap_err();
        assert_eq!(e.kind, "device_error");
        assert_eq!(e.n_err, Some(7));

        // 返回地址与请求不符
        let wrong_addr = amem(0x2000_0004, 4, 0, 0, &[1, 2, 3, 4]);
        assert_eq!(
            parse_amem_chunk(&wrong_addr, 0x2000_0000, 4)
                .unwrap_err()
                .kind,
            "address_mismatch"
        );

        // 头不足 24 字节
        let tiny = vec![0u8; 10];
        assert_eq!(
            parse_amem_chunk(&tiny, 0x2000_0000, 4).unwrap_err().kind,
            "short_read"
        );

        // 尾部多出未声明字节也不静默吞掉
        let extra = amem(0x2000_0000, 4, 0, 0, &[1, 2, 3, 4, 5]);
        assert_eq!(
            parse_amem_chunk(&extra, 0x2000_0000, 4).unwrap_err().kind,
            "length_mismatch"
        );
    }
}
