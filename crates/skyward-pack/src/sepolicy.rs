//! Minimal binary SELinux policy (`sepolicy`) patcher for recovery ramdisks.
//!
//! Ensures `allow kernel recovery:fd use;` is present so the kernel's `loop`
//! driver kthreads (running in the enforcing `kernel` domain) can read APEX
//! backing files opened by the `recovery` process.

use anyhow::{ensure, Context, Result};
use std::collections::HashMap;

const POLICYDB_MAGIC: u32 = 0xf97c_ff8c;
const POLICYDB_VERSION_MLS: u32 = 19;
const POLICYDB_VERSION_AVTAB: u32 = 20;
const POLICYDB_VERSION_POLCAP: u32 = 22;
const POLICYDB_VERSION_PERMISSIVE: u32 = 23;
const POLICYDB_VERSION_BOUNDARY: u32 = 24;
const POLICYDB_VERSION_NEW_OBJECT_DEFAULTS: u32 = 27;
const POLICYDB_VERSION_DEFAULT_TYPE: u32 = 28;
const POLICYDB_VERSION_CONSTRAINT_NAMES: u32 = 29;

const AVTAB_ALLOWED: u16 = 0x0001;
const AVTAB_AV: u16 = 0x0007;
const AVTAB_TYPE: u16 = 0x0070;
const AVTAB_XPERMS: u16 = 0x0700;
/// `specified: u8`, `driver: u8`, `perms: [u32; 8]`.
const AVTAB_XPERMS_DATUM_BYTES: usize = 34;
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

    fn skip_bytes(&mut self, len: usize) -> Result<()> {
        let end = self.pos.checked_add(len).context("sepolicy offset overflow")?;
        ensure!(end <= self.bytes.len(), "unexpected end of sepolicy");
        self.pos = end;
        Ok(())
    }

    fn str(&mut self, len: u32) -> Result<String> {
        let len = usize::try_from(len).context("string length overflow")?;
        let end = self.pos.checked_add(len).context("unexpected end of sepolicy")?;
        let slice = self.bytes.get(self.pos..end).context("unexpected end of sepolicy")?;
        self.pos = end;
        String::from_utf8(slice.to_vec()).context("non-UTF-8 symbol in sepolicy")
    }

    fn skip_ebitmap(&mut self) -> Result<()> {
        let _mapsize = self.u32()?;
        let _highbit = self.u32()?;
        let count = usize::try_from(self.u32()?).context("ebitmap count overflow")?;
        let bytes = count.checked_mul(12).context("ebitmap size overflow")?;
        self.skip_bytes(bytes).context("ebitmap runs past end of sepolicy")
    }

    fn skip_constraints(&mut self, count: u32, ver: u32) -> Result<()> {
        for _ in 0..count {
            let _perms = self.u32()?;
            let nexpr = self.u32()?;
            for _ in 0..nexpr {
                let et = self.u32()?;
                let _attr = self.u32()?;
                let _op = self.u32()?;
                if et == CEXPR_NAMES {
                    self.skip_ebitmap()?;
                    if ver >= POLICYDB_VERSION_CONSTRAINT_NAMES {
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
    ensure!(ver >= POLICYDB_VERSION_AVTAB, "unsupported SELinux policy version {ver}");
    let _cfg = r.u32()?;
    let sym_num = r.u32()?;
    let _ocon_num = r.u32()?;
    ensure!(sym_num >= 8, "expected at least 8 symbol tables, got {sym_num}");

    if ver >= POLICYDB_VERSION_POLCAP {
        r.skip_ebitmap()?; // policy_caps
    }
    if ver >= POLICYDB_VERSION_PERMISSIVE {
        r.skip_ebitmap()?; // permissive_map
    }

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
        if ver >= POLICYDB_VERSION_NEW_OBJECT_DEFAULTS {
            let _ = (r.u32()?, r.u32()?, r.u32()?); // default user, role, range
        }
        if ver >= POLICYDB_VERSION_DEFAULT_TYPE {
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
        let (klen, _val) = (r.u32()?, r.u32()?);
        if ver >= POLICYDB_VERSION_BOUNDARY {
            let _bounds = r.u32()?;
        }
        let _rname = r.str(klen)?;
        r.skip_ebitmap()?;
        r.skip_ebitmap()?;
    }

    // 3: types
    let (_prim, nel) = (r.u32()?, r.u32()?);
    let mut kernel_type = None;
    let mut recovery_type = None;
    for _ in 0..nel {
        let (klen, val, _prop) = (r.u32()?, r.u32()?, r.u32()?);
        if ver >= POLICYDB_VERSION_BOUNDARY {
            let _bounds = r.u32()?;
        }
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
        let (klen, _val) = (r.u32()?, r.u32()?);
        if ver >= POLICYDB_VERSION_BOUNDARY {
            let _bounds = r.u32()?;
        }
        let _uname = r.str(klen)?;
        r.skip_ebitmap()?;
        if ver >= POLICYDB_VERSION_MLS {
            let items = r.u32()?;
            for _ in 0..items {
                let _sens = r.u32()?;
                r.skip_ebitmap()?;
            }
            let _dflt_sens = r.u32()?;
            r.skip_ebitmap()?;
        }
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
    for i in 0..avtab_nel {
        let entry_pos = r.pos;
        let src = r.u16()?;
        let dst = r.u16()?;
        let cls = r.u16()?;
        let spec = r.u16()?;
        if spec & AVTAB_XPERMS != 0 {
            ensure!(spec & !AVTAB_XPERMS == 0, "unexpected avtab xperms specifier {spec:#x} at entry {i}");
            r.skip_bytes(AVTAB_XPERMS_DATUM_BYTES)?;
            continue;
        }
        ensure!(
            spec & (AVTAB_AV | AVTAB_TYPE) != 0 && spec & !(AVTAB_AV | AVTAB_TYPE) == 0,
            "unexpected avtab specifier {spec:#x} at entry {i}"
        );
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

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn push_ebitmap_empty(out: &mut Vec<u8>) {
        push_u32(out, 64);
        push_u32(out, 0);
        push_u32(out, 0);
    }

    fn avtab_entry(src: u16, dst: u16, cls: u16, spec: u16, data: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(12);
        push_u16(&mut out, src);
        push_u16(&mut out, dst);
        push_u16(&mut out, cls);
        push_u16(&mut out, spec);
        push_u32(&mut out, data);
        out
    }

    fn xperms_entry(src: u16, dst: u16, cls: u16, spec: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(42);
        push_u16(&mut out, src);
        push_u16(&mut out, dst);
        push_u16(&mut out, cls);
        push_u16(&mut out, spec);
        out.push(0x01); // specified: xperms ioctl driver
        out.push(0x54); // driver
        out.extend_from_slice(&[0xaa; 32]);
        out
    }

    fn make_policy(ver: u32, avtab_entries: &[Vec<u8>]) -> (Vec<u8>, usize) {
        let mut p = Vec::new();
        push_u32(&mut p, POLICYDB_MAGIC);
        push_u32(&mut p, 8);
        p.extend_from_slice(b"SE Linux");
        push_u32(&mut p, ver);
        push_u32(&mut p, 1); // MLS
        push_u32(&mut p, 8); // sym_num
        push_u32(&mut p, 0); // ocon_num
        push_ebitmap_empty(&mut p); // policy_caps
        push_ebitmap_empty(&mut p); // permissive_map
        // 0: commons
        push_u32(&mut p, 0);
        push_u32(&mut p, 0);
        // 1: classes (fd = 1, perm use = 1)
        push_u32(&mut p, 1);
        push_u32(&mut p, 1);
        push_u32(&mut p, 2); // klen
        push_u32(&mut p, 0); // clen
        push_u32(&mut p, 1); // val
        push_u32(&mut p, 1); // nprim
        push_u32(&mut p, 1); // nnel
        push_u32(&mut p, 0); // ncons
        p.extend_from_slice(b"fd");
        push_u32(&mut p, 3); // plen
        push_u32(&mut p, 1); // pval
        p.extend_from_slice(b"use");
        push_u32(&mut p, 0); // nvt
        push_u32(&mut p, 0); // default_user
        push_u32(&mut p, 0); // default_role
        push_u32(&mut p, 0); // default_range
        push_u32(&mut p, 0); // default_type
        // 2: roles
        push_u32(&mut p, 0);
        push_u32(&mut p, 0);
        // 3: types (kernel = 1, recovery = 2)
        push_u32(&mut p, 2);
        push_u32(&mut p, 2);
        for (name, val) in [(b"kernel".as_slice(), 1u32), (b"recovery".as_slice(), 2u32)] {
            push_u32(&mut p, name.len() as u32);
            push_u32(&mut p, val);
            push_u32(&mut p, 1); // prop
            push_u32(&mut p, 0); // bounds
            p.extend_from_slice(name);
        }
        // 4..=7: users, bools, levels, cats
        for _ in 0..4 {
            push_u32(&mut p, 0);
            push_u32(&mut p, 0);
        }
        let avtab_pos = p.len();
        push_u32(&mut p, avtab_entries.len() as u32);
        for entry in avtab_entries {
            p.extend_from_slice(entry);
        }
        p.extend_from_slice(b"TAIL");
        (p, avtab_pos)
    }

    #[test]
    fn skips_xperms_and_keeps_existing_allow_rule_without_duplicating() {
        let (policy, _) = make_policy(33, &[xperms_entry(1, 2, 1, 0x0100), avtab_entry(1, 2, 1, AVTAB_ALLOWED, 1)]);
        let patched = allow_kernel_recovery_fd_use(&policy).unwrap();
        assert_eq!(patched, policy);
    }

    #[test]
    fn skips_xperms_and_updates_existing_entry_in_place() {
        let xperms = xperms_entry(1, 2, 1, 0x0100);
        let (policy, avtab_pos) = make_policy(33, &[xperms.clone(), avtab_entry(1, 2, 1, AVTAB_ALLOWED, 0x2)]);
        let patched = allow_kernel_recovery_fd_use(&policy).unwrap();
        assert_eq!(patched.len(), policy.len());
        let entry_pos = avtab_pos + 4 + xperms.len();
        assert_eq!(u32::from_le_bytes(patched[entry_pos + 8..entry_pos + 12].try_into().unwrap()), 0x3);
        assert_eq!(&patched[patched.len() - 4..], b"TAIL");
    }

    #[test]
    fn skips_xperms_and_inserts_when_rule_is_absent() {
        let xperms = xperms_entry(1, 2, 1, 0x0100);
        let (policy, avtab_pos) = make_policy(33, std::slice::from_ref(&xperms));
        let patched = allow_kernel_recovery_fd_use(&policy).unwrap();
        assert_eq!(patched.len(), policy.len() + 12);
        assert_eq!(u32::from_le_bytes(patched[avtab_pos..avtab_pos + 4].try_into().unwrap()), 2);
        assert_eq!(&patched[avtab_pos + 4..avtab_pos + 16], avtab_entry(1, 2, 1, AVTAB_ALLOWED, 1).as_slice());
        assert_eq!(&patched[avtab_pos + 16..avtab_pos + 16 + xperms.len()], xperms.as_slice());
        assert_eq!(&patched[patched.len() - 4..], b"TAIL");
    }

    #[test]
    fn rejects_unknown_avtab_specifier() {
        let (policy, _) = make_policy(33, &[avtab_entry(1, 2, 1, 0x4000, 0)]);
        assert!(allow_kernel_recovery_fd_use(&policy).is_err());
    }
}
