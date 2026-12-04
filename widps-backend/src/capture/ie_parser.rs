pub fn security_signature(data: &[u8], mut pos: usize) -> Option<String> {
    let mut sig = String::new();

    while pos + 2 <= data.len() {
        let tag = data[pos];
        let len = data[pos + 1] as usize;
        if pos + 2 + len > data.len() {
            break;
        }
        let body = &data[pos + 2..pos + 2 + len];

        match tag {
            48 => {
                if let Some(s) = parse_cipher_block(body, 2, true) {
                    sig.push_str("RSN[");
                    sig.push_str(&s);
                    sig.push(']');
                }
            }
            221 => {
                // Microsoft WPA OUI 00:50:F2, type 1
                if body.len() >= 4 && body[0..3] == [0x00, 0x50, 0xF2] && body[3] == 0x01 {
                    if let Some(s) = parse_cipher_block(body, 4 + 2, false) {
                        sig.push_str("WPA[");
                        sig.push_str(&s);
                        sig.push(']');
                    }
                }
            }
            _ => {}
        }

        pos += 2 + len;
    }

    Some(if sig.is_empty() { "OPEN".to_string() } else { sig })
}

fn cipher_name(suite: &[u8]) -> String {
    if suite.len() != 4 {
        return "?".to_string();
    }
    match suite[3] {
        1 => "WEP40".into(),
        2 => "TKIP".into(),
        4 => "CCMP".into(),
        5 => "WEP104".into(),
        8 => "GCMP".into(),
        n => format!("C{}", n),
    }
}

fn akm_name(suite: &[u8]) -> String {
    if suite.len() != 4 {
        return "?".to_string();
    }
    match suite[3] {
        1 => "802.1X".into(),
        2 => "PSK".into(),
        6 => "PSK-SHA256".into(),
        8 => "SAE".into(), // WPA3
        18 => "OWE".into(),
        n => format!("A{}", n),
    }
}

fn parse_cipher_block(body: &[u8], skip: usize, read_rsn_caps: bool) -> Option<String> {
    if body.len() < skip + 6 {
        return None;
    }
    let mut pos = skip;
    let group = cipher_name(&body[pos..pos + 4]);
    pos += 4;

    if pos + 2 > body.len() {
        return Some(format!("grp={}", group));
    }
    let pairwise_count = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let mut pairwise = Vec::new();
    for _ in 0..pairwise_count {
        if pos + 4 > body.len() { break; }
        pairwise.push(cipher_name(&body[pos..pos + 4]));
        pos += 4;
    }

    let mut akms = Vec::new();
    if pos + 2 <= body.len() {
        let akm_count = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        for _ in 0..akm_count {
            if pos + 4 > body.len() { break; }
            akms.push(akm_name(&body[pos..pos + 4]));
            pos += 4;
        }
    }

    // 802.11w PMF flags reside in RSN Capabilities (2 LE bytes after AKM list):
    // bit 6 (0x0040) = MFPR (Management Frame Protection Required)
    // bit 7 (0x0080) = MFPC (Management Frame Protection Capable)
    let mut pmf = "";
    if read_rsn_caps && pos + 2 <= body.len() {
        let caps = u16::from_le_bytes([body[pos], body[pos + 1]]);
        let mfpr = (caps & 0x0040) != 0;
        let mfpc = (caps & 0x0080) != 0;
        pmf = if mfpr {
            ",pmf=Req"
        } else if mfpc {
            ",pmf=Cap"
        } else {
            ",pmf=None"
        };
    }

    Some(format!("grp={},pw={:?},akm={:?}{}", group, pairwise, akms, pmf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wpa3_sae_with_pmf_required() {
        // RSN IE (tag 48): version=1, grp=CCMP, 1x pw=CCMP, 1x akm=SAE(8), caps=0x00C0 (MFPC|MFPR)
        let ie = [
            48u8, 20,
            0x01, 0x00,             // version
            0x00, 0x0F, 0xAC, 0x04, // grp CCMP
            0x01, 0x00,             // pairwise count 1
            0x00, 0x0F, 0xAC, 0x04, // pw CCMP
            0x01, 0x00,             // akm count 1
            0x00, 0x0F, 0xAC, 0x08, // akm SAE
            0xC0, 0x00,             // RSN caps: MFPR + MFPC
        ];
        let sig = security_signature(&ie, 0).unwrap();
        assert!(sig.contains("SAE"), "{}", sig);
        assert!(sig.contains("pmf=Req"), "{}", sig);
    }
}
