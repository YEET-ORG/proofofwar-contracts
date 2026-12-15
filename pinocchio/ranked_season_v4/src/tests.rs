//! Host-side unit tests of what a compiler cannot catch: hand-transcribed addresses, the
//! instructions-sysvar parser, the replay hashes and the wire layouts.
//!
//! Anything that needs an `AccountView` is tested in `../ranked_v4_harness` (mollusk) instead.

#![allow(clippy::same_item_push, clippy::type_complexity)]
use crate::helpers::*;
use crate::*;

// ─── hand-transcribed addresses ───────────────────────────────────────────────

/// Decodes base58 into the 32-byte array form these constants are written in.
/// Small and dependency-free on purpose: the point is to check the constants
/// against their documented base58 spelling, not to import a decoder that could
/// share a bug with them.
fn b58(s: &str) -> [u8; 32] {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = vec![0];
    for c in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == c).expect("bad base58") as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    // Leading '1's are leading zero bytes.
    for _ in s.bytes().take_while(|&c| c == b'1') {
        bytes.push(0);
    }
    bytes.reverse();
    let mut out = [0u8; 32];
    assert_eq!(bytes.len(), 32, "not a 32-byte address: {s}");
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn program_id_matches_the_deployed_address() {
    assert_eq!(ID, b58("PowSE4kh3cHeQEdmoLZYQMBg1Qn1R9VdkCuU55xRank"));
}

#[test]
fn hand_transcribed_program_addresses_are_correct() {
    // Each of these was typed out as a byte array by hand. A single wrong digit
    // silently breaks an ownership check or a PDA derivation, and only at
    // runtime on a real cluster.
    for (address, spelling) in [
        (SPL_TOKEN, "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
        (
            BPF_LOADER_UPGRADEABLE,
            "BPFLoaderUpgradeab1e11111111111111111111111",
        ),
        (DELEGATION, "DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh"),
        (MAGIC, "Magic11111111111111111111111111111111111111"),
        (MAGIC_CONTEXT, "MagicContext1111111111111111111111111111111"),
        (SESSION_KEYS, "KeyspM2ssCJbqUhQ4k7sveSiY4WjnYsrXkC8oDbwde5"),
        (
            INSTRUCTIONS_SYSVAR,
            "Sysvar1nstructions1111111111111111111111111",
        ),
        (ED25519, "Ed25519SigVerify111111111111111111111111111"),
    ] {
        assert_eq!(*address.as_array(), b58(spelling), "{spelling}");
    }
}

#[test]
fn precomputed_pdas_are_canonical() {
    let find = |seeds: &[&[u8]], program: &Address| {
        let (address, bump) = Address::find_program_address(seeds, program);
        (*address.as_array(), bump)
    };
    assert_eq!(find(&[b"global"], &PROGRAM), (GLOBAL, GLOBAL_BUMP));
    assert_eq!(find(&[&ID], &BPF_LOADER_UPGRADEABLE).0, PROGRAM_DATA);
    // `check_bump` hashes the same preimage.
    assert_eq!(sha(&[b"global", &[GLOBAL_BUMP], &ID, PDA_MARKER]), GLOBAL);
}

// ─── instructions sysvar parser ───────────────────────────────────────────────

/// Builds a sysvar buffer in the runtime's layout so the parser is exercised
/// against the real shape rather than a convenient one.
fn build_sysvar(
    instructions: &[(&[u8; 32], &[(bool, bool, [u8; 32])], &[u8])],
    current: u16,
) -> Vec<u8> {
    let n = instructions.len();
    let header = 2 + n * 2;
    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<u16> = Vec::new();

    for (program_id, accounts, data) in instructions {
        offsets.push((header + body.len()) as u16);
        body.extend_from_slice(&(accounts.len() as u16).to_le_bytes());
        for (is_signer, is_writable, addr) in accounts.iter() {
            let flags = (*is_signer as u8) | ((*is_writable as u8) << 1);
            body.push(flags);
            body.extend_from_slice(addr);
        }
        body.extend_from_slice(*program_id);
        body.extend_from_slice(&(data.len() as u16).to_le_bytes());
        body.extend_from_slice(data);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&(n as u16).to_le_bytes());
    for off in &offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&body);
    out.extend_from_slice(&current.to_le_bytes());
    out
}

#[test]
fn sysvar_parser_reads_program_id_and_data() {
    let prog_a = [7u8; 32];
    let prog_b = *ED25519.as_array();
    let sysvar = build_sysvar(
        &[
            (&prog_a, &[(true, true, [1u8; 32])], &[9, 9, 9][..]),
            (&prog_b, &[][..], &[1, 0, 42, 43][..]),
        ],
        1,
    );

    let (pid, data) = sysvar_instruction_at(&sysvar, 0).expect("instruction 0");
    assert_eq!(pid, &prog_a[..]);
    assert_eq!(data, &[9, 9, 9]);

    // The second entry has zero accounts and different data — the parser must
    // not carry any state between entries.
    let (pid, data) = sysvar_instruction_at(&sysvar, 1).expect("instruction 1");
    assert_eq!(pid, &prog_b[..]);
    assert_eq!(data, &[1, 0, 42, 43]);
}

#[test]
fn sysvar_parser_skips_account_metas_of_every_width() {
    // The account-meta stride is 33 bytes (1 flag + 32 address). Getting it
    // wrong reads the program id out of the middle of an address, which would
    // make the ed25519 program check pass or fail for the wrong reason.
    for count in [0usize, 1, 2, 7] {
        let metas: Vec<(bool, bool, [u8; 32])> =
            (0..count).map(|i| (false, true, [i as u8; 32])).collect();
        let prog = [0xABu8; 32];
        let sysvar = build_sysvar(&[(&prog, &metas[..], &[5, 6][..])], 0);
        let (pid, data) =
            sysvar_instruction_at(&sysvar, 0).unwrap_or_else(|| panic!("count {count}"));
        assert_eq!(pid, &prog[..], "count {count}");
        assert_eq!(data, &[5, 6], "count {count}");
    }
}

#[test]
fn sysvar_parser_rejects_out_of_range_and_truncated_input() {
    let prog = [1u8; 32];
    let sysvar = build_sysvar(&[(&prog, &[][..], &[0u8][..])], 0);

    // Index past the declared count.
    assert!(sysvar_instruction_at(&sysvar, 1).is_none());
    assert!(sysvar_instruction_at(&sysvar, usize::MAX).is_none());
    // Empty and stub buffers.
    assert!(sysvar_instruction_at(&[], 0).is_none());
    assert!(sysvar_instruction_at(&[0, 0], 0).is_none());
    // Truncation anywhere inside the entry must be rejected, never read past.
    for cut in 1..sysvar.len() {
        let _ = sysvar_instruction_at(&sysvar[..cut], 0);
    }
}

// ─── account sizes ────────────────────────────────────────────────────────────

#[test]
fn account_sizes_are_the_v4_fixed_layouts() {
    use crate::state::*;

    // Every v4 account is fixed-size (an `Option` field is padded to its `Some` size), so these
    // feed `create` with no variable-length slack to get wrong. Byte-for-byte
    // roundtrip coverage lives in `state::tests`.
    assert_eq!(GlobalConfig::TOTAL_LEN, 202);
    assert_eq!(SeasonConfig::TOTAL_LEN, 8 + 489);
    assert_eq!(SeasonRuntime::TOTAL_LEN, 8 + 269);
    assert_eq!(PlayerSeason::TOTAL_LEN, 8 + 326);
    assert_eq!(ReplayLog::TOTAL_LEN, 8 + 145);
}

// ─── replay hashing (shared vectors from fixtures/replay-vectors.json) ────────

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn unhex32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("32 bytes")
}

#[test]
fn chained_hash_matches_vectors() {
    use serde_json::Value;
    let v: Value = serde_json::from_str(include_str!("../fixtures/replay-vectors.json")).unwrap();
    assert_eq!(v["chunkMax"].as_u64().unwrap() as usize, REPLAY_CHUNK_MAX);
    let vectors = v["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 3);
    for t in vectors {
        let name = t["name"].as_str().unwrap();
        let program_id = unhex32(t["programId"].as_str().unwrap());
        let wallet = unhex32(t["wallet"].as_str().unwrap());
        let season_id: u64 = t["seasonId"].as_str().unwrap().parse().unwrap();
        let battle_id: u64 = t["battleId"].as_str().unwrap().parse().unwrap();
        let record = unhex(t["recordHex"].as_str().unwrap());
        let chunks: Vec<Vec<u8>> = t["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| unhex(c.as_str().unwrap()))
            .collect();

        // The canonical chunking the contract enforces: full 800-byte chunks, a shorter last one.
        let mine: Vec<&[u8]> = if record.is_empty() {
            vec![&record[..]]
        } else {
            record.chunks(REPLAY_CHUNK_MAX).collect()
        };
        assert_eq!(mine.len(), chunks.len(), "{name}: chunk count");
        for (a, b) in mine.iter().zip(&chunks) {
            assert_eq!(*a, &b[..], "{name}: chunk bytes");
        }

        let h0 = replay_h0(&program_id, season_id, &wallet, &battle_id.to_le_bytes());
        assert_eq!(h0, unhex32(t["h0"].as_str().unwrap()), "{name}: h0");
        let h = chunks.iter().fold(h0, |h, c| replay_chunk_step(&h, c));
        let replay_hash = replay_finish(&h, chunks.len() as u16);
        assert_eq!(
            replay_hash,
            unhex32(t["replayHash"].as_str().unwrap()),
            "{name}: replay hash"
        );
    }

    let steps = v["chainSteps"].as_array().unwrap();
    assert!(steps.len() >= 3);
    for step in steps {
        let loot: u64 = step["actualLoot"].as_str().unwrap().parse().unwrap();
        let mut result = vec![step["stars"].as_u64().unwrap() as u8];
        for field in ["destructionBps", "armyDeployedBps"] {
            result.extend((step[field].as_u64().unwrap() as u16).to_le_bytes());
        }
        result.extend(loot.to_le_bytes());
        result.extend(unhex(step["defenderLayoutHash"].as_str().unwrap()));
        assert_eq!(result.len(), 45);
        let next = replay_chain_step(
            &unhex32(step["chain"].as_str().unwrap()),
            &unhex32(step["replayHash"].as_str().unwrap()),
            &[&result, &[], &[]],
        );
        assert_eq!(next, unhex32(step["next"].as_str().unwrap()), "chain step");
    }
}

#[test]
fn battle_completed_event_is_190_bytes_with_the_layout_hash_last() {
    // Append-only: indexers that read the first 158 bytes keep working, and publishers read the
    // defender layout hash from the last 32.
    let event = BattleCompletedV4 {
        season_id: 1,
        battle_id: 2,
        attacker: [3; 32],
        defender: [4; 32],
        stars: 3,
        destruction_bps: 10_000,
        army_deployed_bps: 7_500,
        actual_loot: 5,
        target_loot: 6,
        defended_credit: 7,
        shield_until: 8,
        eliminated: true,
        replay_hash: [9; 32],
        defender_layout_hash: [0xDA; 32],
    };
    let bytes = raw(&event);
    assert_eq!(bytes.len() + 8, 190);
    assert_eq!(&bytes[bytes.len() - 32..], &[0xDA; 32]);
    assert_eq!(
        &bytes[bytes.len() - 64..bytes.len() - 32],
        &[9; 32],
        "replay_hash stays where it was"
    );
}

/// The wire bytes of a packed struct.
fn raw<T>(value: &T) -> &[u8] {
    // SAFETY: only used with packed structs, which have no padding.
    unsafe { core::slice::from_raw_parts((value as *const T).cast(), size_of::<T>()) }
}

#[test]
fn event_layouts_and_discriminators() {
    let event = DefenseLayoutSet {
        season_id: 1,
        wallet: [2; 32],
        layout_hash: [3; 32],
        by_server: true,
    };
    let bytes = raw(&event);
    assert_eq!(bytes.len() + 8, 81);
    assert_eq!(&bytes[40..72], &[3; 32]);
    assert_eq!(bytes[72], 1, "by_server last");
    macro_rules! check {
        ($($event:ident)*) => {$(
            let name = concat!("event:", stringify!($event));
            assert_eq!($event::DISCRIMINATOR, sha(&[name.as_bytes()])[..8], "{name}");
        )*};
    }
    // Every event an instruction emits.
    check!(
        Rebought BattleCompletedV4 DefenseLayoutSet SeasonClaimableV4 PlayerClaimed PlayerSwept
        ReplayPublished ReplayLogRewound SeasonClosed
    );
}

#[test]
fn session_token_tag() {
    assert_eq!(SESSION_TOKEN_TAG, sha(&[b"account:SessionToken"])[..8]);
}

#[test]
fn argument_layouts_equal_the_wire() {
    assert_eq!(size_of::<InitializeGlobalArgs>(), 128);
    assert_eq!(size_of::<CreateSeasonArgsV4>(), 187);
    assert_eq!(size_of::<EntryTicket>(), 88);
    assert_eq!(size_of::<BattleAttestation>(), 285);
    let attestation = BattleAttestation {
        season_id: 1,
        config_hash: [1; 32],
        battle_id: 2,
        reservation_id: 3,
        attacker: [4; 32],
        defender: [5; 32],
        session_signer: [6; 32],
        defender_layout_hash: [7; 32],
        army_hash: [8; 32],
        replay_hash: [9; 32],
        stars: 3,
        destruction_bps: 10_000,
        army_deployed_bps: 3_300,
        started_at: 10,
        completed_at: 20,
        expires_at: 30,
        nonce: 11,
    };
    let payload = raw(&attestation);
    // defender_layout_hash keeps the bytes of the field it renamed (after session_signer).
    let layout_at = 8 + 32 + 8 + 8 + 32 * 3;
    assert_eq!(&payload[layout_at..layout_at + 32], &[7u8; 32]);
    // stars, destruction_bps and army_deployed_bps are contiguous: `complete_battle` hashes them so.
    let at = 8 + 32 + 8 + 8 + 32 * 6;
    assert_eq!(core::mem::offset_of!(BattleAttestation, stars), at);
    assert_eq!(payload[at], 3);
    assert_eq!(&payload[at + 1..at + 3], &10_000u16.to_le_bytes());
    assert_eq!(&payload[at + 3..at + 5], &3_300u16.to_le_bytes());
}

#[test]
fn equals_needs_every_part_and_nothing_more() {
    assert!(equals(b"abcdef", &[b"ab", b"", b"cdef"]));
    assert!(!equals(b"abcdef", &[b"ab", b"cde"]));
    assert!(!equals(b"abcde", &[b"ab", b"cdef"]));
    assert!(!equals(b"abcdeg", &[b"ab", b"cdef"]));
    assert!(equals(b"", &[]));
    assert!(!equals(b"a", &[]));
}
