//! Minimal binary SELinux policy (`sepolicy`) patcher for recovery ramdisks.
//!
//! Ensures `allow kernel recovery:fd use;` is present so the kernel's `loop`
//! driver kthreads (running in the enforcing `kernel` domain) can read APEX
//! backing files opened by the `recovery` process.

use anyhow::{ensure, Context, Result};
use std::collections::HashMap;

const POLICYDB_MAGIC: u32 = 0xf97c_ff8c;
const AVTAB_ALLOWED: u16 = 0x0001;
const CEXPR_NAMES: u32 = 5;

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn u32(&mut self) -> Result<u32> {
        let end = self.pos.checked_add(4).context("unexpected end of sepolicy")?;
        let slice = self.bytes.get(self.pos..end).context("unexpected end of sepolicy")?;
        self.pos = end;
        Ok(u32::from_le_bytes(slice.try_into().unwrap()))
    }

    fn u16(&mut self) -> Result<u16> {
        let end = self.pos.checked_add(2).context("unexpected end of sepolicy")?;
        let slice = self.bytes.get(self.pos..end).context("unexpected end of sepolicy")?;
        self.pos = end;
        Ok(u16::from_le_bytes(slice.try_into().unwrap()))
    }

    fn str(&mut self, len: u32) -> Result<String> {
        let len = usize::try_from(len).context("string length overflow")?;
        let end = self.pos.checked_add(len).context("unexpected end of sepolicy")?;
        let slice = self.bytes.get(self.pos..end).context("unexpected end of sepolicy")?;
        self.pos = end;
        Ok(String::from_utf8(slice.to_vec()).context("non-UTF-8 symbol in sepolicy")?)
    }

    fn skip_ebitmap(&mut self) -> Result<()> {
        let _mapsize = self.u32()?;
        let _highbit = self.u32()?;
        let count = usize::try_from(self.u32()?).context("ebitmap count overflow")?;
        let bytes = count.checked_mul(12).context("ebitmap size overflow")?;
        self.pos = self.pos.checked_add(bytes).context("unexpected end of sepolicy")?;
        ensure!(self.pos <= self.bytes.len(), "ebitmap runs past end of sepolicy");
        Ok(())
    }

    fn skip_constraints(&mut self, count: u32, ver: u32) -> Result<()> {
        for _ in 0..count {
            let _perms = self.u32()?;
            let nexpr = self.u32()?;
            for _ in 0..nexpr {
                let et = self.u32()?;
                let _op = self.u32()?;
                let _attr = self.u32()?;
                if et == CEXPR_NAMES {
                    self.skip_ebitmap()?;
                    if ver >= 25 {
                        self.skip_ebitmap()?;
                        self.skip_ebitmap()?;
                        let _flags = self.u32()?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Add `allow kernel recovery:fd use;` to a binary SELinux policy if it is not
/// already allowed.
pub fn allow_kernel_recovery_fd_use(policy: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader::new(policy);
    ensure!(r.u32()? == POLICYDB_MAGIC, "not a binary SELinux policy");
    let id_len = r.u32()?;
    let id = r.str(id_len)?;
    ensure!(id == "SE Linux", "unexpected SELinux policy header {id:?}");
    let ver = r.u32()?;
    let _cfg = r.u32()?;
    let sym_num = r.u32()?;
    let _ocon_num = r.u32()?;
    ensure!(sym_num >= 8, "expected at least 8 symbol tables, got {sym_num}");

    r.skip_ebitmap()?; // policy_caps
    r.skip_ebitmap()?; // permissive_map

    // 0: common permissions
    let mut commons: HashMap<String, HashMap<String, u32>> = HashMap::new();
    let (_prim, nel) = (r.u32()?, r.u32()?);
    for _ in 0..nel {
        let (klen, _val, _nprim, nnel) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let cname = r.str(klen)?;
        let mut perms = HashMap::new();
        for _ in 0..nnel {
            let (plen, pval) = (r.u32()?, r.u32()?);
            perms.insert(r.str(plen)?, pval);
        }
        commons.insert(cname, perms);
    }

    // 1: classes
    let (_prim, nel) = (r.u32()?, r.u32()?);
    let mut fd_class = None;
    let mut use_perm = None;
    for _ in 0..nel {
        let (klen, clen, val, _nprim, nnel, ncons) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let name = r.str(klen)?;
        let com = if clen > 0 { r.str(clen)? } else { String::new() };
        let mut perms = commons.get(&com).cloned().unwrap_or_default();
        for _ in 0..nnel {
            let (plen, pval) = (r.u32()?, r.u32()?);
            perms.insert(r.str(plen)?, pval);
        }
        if name == "fd" {
            fd_class = Some(val);
            use_perm = perms.get("use").copied();
        }
        r.skip_constraints(ncons, ver)?;
        let nvt = r.u32()?;
        r.skip_constraints(nvt, ver)?;
        if ver >= 27 {
            let _ = (r.u32()?, r.u32()?, r.u32()?); // default user, role, range
        }
        if ver >= 28 {
            let _ = r.u32()?; // default type
        }
    }
    let fd_class = u16::try_from(fd_class.context("sepolicy has no 'fd' class")?)?;
    let use_perm = use_perm.context("sepolicy 'fd' class has no 'use' permission")?;
    ensure!((1..=32).contains(&use_perm), "unexpected 'use' permission bit {use_perm}");
    let perm_bit = 1u32 << (use_perm - 1);

    // 2: roles
    let (_prim, nel) = (r.u32()?, r.u32()?);
    for _ in 0..nel {
        let (klen, _val, _bounds) = (r.u32()?, r.u32()?, r.u32()?);
        let _rname = r.str(klen)?;
        r.skip_ebitmap()?;
        r.skip_ebitmap()?;
    }

    // 3: types
    let (_prim, nel) = (r.u32()?, r.u32()?);
    let mut kernel_type = None;
    let mut recovery_type = None;
    for _ in 0..nel {
        let (klen, val, _prop, _bounds) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let tname = r.str(klen)?;
        if tname == "kernel" {
            kernel_type = Some(val);
        } else if tname == "recovery" {
            recovery_type = Some(val);
        }
    }
    let kernel_type = u16::try_from(kernel_type.context("sepolicy has no 'kernel' type")?)?;
    let recovery_type = u16::try_from(recovery_type.context("sepolicy has no 'recovery' type")?)?;

    // 4: users
    let (_prim, nel) = (r.u32()?, r.u32()?);
    for _ in 0..nel {
        let (klen, _val, _bounds) = (r.u32()?, r.u32()?, r.u32()?);
        let _uname = r.str(klen)?;
        r.skip_ebitmap()?;
        let items = r.u32()?;
        for _ in 0..items {
            let _sens = r.u32()?;
            r.skip_ebitmap()?;
        }
        let _dflt_sens = r.u32()?;
        r.skip_ebitmap()?;
    }

    // 5: bools
    let (_prim, nel) = (r.u32()?, r.u32()?);
    for _ in 0..nel {
        let (_val, _state, klen) = (r.u32()?, r.u32()?, r.u32()?);
        let _bname = r.str(klen)?;
    }

    // 6: levels
    let (_prim, nel) = (r.u32()?, r.u32()?);
    for _ in 0..nel {
        let (klen, _isalias) = (r.u32()?, r.u32()?);
        let _lname = r.str(klen)?;
        let _sens = r.u32()?;
        r.skip_ebitmap()?;
    }

    // 7: cats
    let (_prim, nel) = (r.u32()?, r.u32()?);
    for _ in 0..nel {
        let (klen, _val, _isalias) = (r.u32()?, r.u32()?, r.u32()?);
        let _cname = r.str(klen)?;
    }

    let avtab_pos = r.pos;
    let avtab_nel = r.u32()?;
    let mut out = policy.to_vec();
    for _ in 0..avtab_nel {
        let entry_pos = r.pos;
        let src = r.u16()?;
        let dst = r.u16()?;
        let cls = r.u16()?;
        let spec = r.u16()?;
        let data = r.u32()?;
        if src == kernel_type && dst == recovery_type && cls == fd_class && spec == AVTAB_ALLOWED {
            if data & perm_bit != 0 {
                return Ok(out);
            }
            out[entry_pos + 8..entry_pos + 12].copy_from_slice(&(data | perm_bit).to_le_bytes());
            return Ok(out);
        }
    }

    let new_nel = avtab_nel.checked_add(1).context("avtab entry count overflow")?;
    out[avtab_pos..avtab_pos + 4].copy_from_slice(&new_nel.to_le_bytes());
    let mut rule = Vec::with_capacity(12);
    rule.extend_from_slice(&kernel_type.to_le_bytes());
    rule.extend_from_slice(&recovery_type.to_le_bytes());
    rule.extend_from_slice(&fd_class.to_le_bytes());
    rule.extend_from_slice(&AVTAB_ALLOWED.to_le_bytes());
    rule.extend_from_slice(&perm_bit.to_le_bytes());
    let insert_at = avtab_pos + 4;
    out.splice(insert_at..insert_at, rule);
    Ok(out)
}
