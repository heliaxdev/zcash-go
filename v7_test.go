package zcash

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

// v7 test vectors from the Zakura PQ corpus (vendored upstream at
// zcash_primitives/src/transaction/tests/data/zip_0248/zakura_pq/, imported
// from github.com/ValarGroup/zcash-test-vectors). Counts are
// [vin, vout, pqVin, pqVout] in corpus order.
var v7VectorCases = []struct {
	name         string
	path         string
	legacyInputs int
	legacyOuts   int
	pqInputs     int
	pqOuts       int
	expiry       uint32
}{
	{"legacy", "assets/zcash_tx_v7_legacy.bin", 1, 2, 0, 0, 100},
	{"mixed", "assets/zcash_tx_v7_mixed.bin", 1, 2, 2, 2, 100},
	{"pq_only", "assets/zcash_tx_v7_pq_only.bin", 0, 0, 2, 2, 100},
	{"pq_outputs", "assets/zcash_tx_v7_pq_outputs.bin", 1, 0, 0, 2, 100},
	{"coinbase", "assets/zcash_tx_v7_coinbase.bin", 0, 0, 0, 1, 3000001},
}

func TestParseV7Vectors(t *testing.T) {
	for _, v := range v7VectorCases {
		t.Run(v.name, func(t *testing.T) {
			raw, err := os.ReadFile(v.path)
			if err != nil {
				t.Fatalf("read %s: %v", v.path, err)
			}

			tx, err := Parse(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}

			if tx.Version != TxVersionV7 {
				t.Errorf("version = %v, want V7", tx.Version)
			}
			if tx.ConsensusBranchID != BranchIdNu8 {
				t.Errorf("branch id = 0x%08x, want Nu8 (0x%08x)", uint32(tx.ConsensusBranchID), uint32(BranchIdNu8))
			}
			if tx.ExpiryHeight != v.expiry {
				t.Errorf("expiry_height = %d, want %d", tx.ExpiryHeight, v.expiry)
			}
			if tx.Sprout != nil {
				t.Errorf("sprout bundle = %v, want nil (v7 has no sprout)", tx.Sprout)
			}
			if tx.Sapling != nil || tx.Orchard != nil || tx.Ironwood != nil {
				t.Error("shielded bundles present, want none (corpus is transparent/PQ only)")
			}
			if tx.Transparent == nil {
				t.Fatal("transparent bundle = nil, want non-nil")
			}
			if got := len(tx.Transparent.Vin); got != v.legacyInputs {
				t.Errorf("vin = %d, want %d", got, v.legacyInputs)
			}
			if got := len(tx.Transparent.Vout); got != v.legacyOuts {
				t.Errorf("vout = %d, want %d", got, v.legacyOuts)
			}
			if got := len(tx.Transparent.PQVin); got != v.pqInputs {
				t.Errorf("PQ vin = %d, want %d", got, v.pqInputs)
			}
			if got := len(tx.Transparent.PQVout); got != v.pqOuts {
				t.Errorf("PQ vout = %d, want %d", got, v.pqOuts)
			}

			// Every input carries sighash variant 0 with its scriptSig.
			for i, in := range tx.Transparent.Vin {
				if len(in.SighashInfo) != 1 || in.SighashInfo[0] != 0 {
					t.Errorf("vin[%d] sighashInfo = %v, want [0x00]", i, in.SighashInfo)
				}
				if len(in.ScriptSig) == 0 {
					t.Errorf("vin[%d] scriptSig empty", i)
				}
			}
			for i, in := range tx.Transparent.PQVin {
				if len(in.SighashInfo) != 1 || in.SighashInfo[0] != 0 {
					t.Errorf("PQ vin[%d] sighashInfo = %v, want [0x00]", i, in.SighashInfo)
				}
			}

			// Input sequence numbers survive; legacy inputs have prevouts.
			for i, in := range tx.Transparent.Vin {
				if in.Prevout.N == 0 && in.Prevout.Hash == ([32]byte{}) {
					t.Errorf("vin[%d] prevout is null", i)
				}
			}

			// The lock time lives in the transparent bundle: present iff there
			// are inputs, absent (0) otherwise.
			hasInputs := v.legacyInputs > 0 || v.pqInputs > 0
			if hasInputs && tx.LockTime == 0 {
				t.Error("lock_time = 0, want nonzero (inputs present)")
			}
			if !hasInputs && tx.LockTime != 0 {
				t.Errorf("lock_time = %d, want 0 (no inputs)", tx.LockTime)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Synthetic v7 transactions for structural validation cases.
// ---------------------------------------------------------------------------

// csAppends encodes n as a canonical CompactSize, appending to dst.
func csAppends(dst []byte, n uint64) []byte {
	switch {
	case n < 253:
		return append(dst, byte(n))
	case n <= 0xFFFF:
		b := make([]byte, 3)
		b[0] = 253
		binary.LittleEndian.PutUint16(b[1:], uint16(n))
		return append(dst, b...)
	case n <= 0xFFFFFFFF:
		b := make([]byte, 5)
		b[0] = 254
		binary.LittleEndian.PutUint32(b[1:], uint32(n))
		return append(dst, b...)
	default:
		b := make([]byte, 9)
		b[0] = 255
		binary.LittleEndian.PutUint64(b[1:], n)
		return append(dst, b...)
	}
}

// v7TxBuilder assembles a v7 transaction from its maps.
type v7TxBuilder struct {
	branchID uint32
	expiry   uint32
	deltas   [][]byte // encoded delta entries
	effects  [][]byte // encoded TLV entries
	auths    [][]byte // encoded TLV entries
}

func newV7TxBuilder() *v7TxBuilder {
	return &v7TxBuilder{branchID: uint32(BranchIdNu8), expiry: 100}
}

func (b *v7TxBuilder) delta(bundleType, variant uint64, value int64) *v7TxBuilder {
	var entry []byte
	entry = csAppends(entry, bundleType)
	entry = csAppends(entry, variant)
	var v [8]byte
	binary.LittleEndian.PutUint64(v[:], uint64(value))
	entry = append(entry, v[:]...)
	b.deltas = append(b.deltas, entry)
	return b
}

// tlv encodes one (type, variant, payload) map entry.
func tlv(bundleType, variant uint64, payload []byte) []byte {
	entry := csAppends(nil, bundleType)
	entry = csAppends(entry, variant)
	entry = csAppends(entry, uint64(len(payload)))
	return append(entry, payload...)
}

func (b *v7TxBuilder) effect(bundleType, variant uint64, payload []byte) *v7TxBuilder {
	b.effects = append(b.effects, tlv(bundleType, variant, payload))
	return b
}

func (b *v7TxBuilder) auth(bundleType, variant uint64, payload []byte) *v7TxBuilder {
	b.auths = append(b.auths, tlv(bundleType, variant, payload))
	return b
}

// appendMap writes a count-prefixed map from its entries.
func appendMap(dst []byte, entries [][]byte) []byte {
	dst = csAppends(dst, uint64(len(entries)))
	for _, e := range entries {
		dst = append(dst, e...)
	}
	return dst
}

func (b *v7TxBuilder) build() []byte {
	var buf []byte
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], 7|0x80000000)
	buf = append(buf, u32[:]...)
	binary.LittleEndian.PutUint32(u32[:], v7VersionGroupID)
	buf = append(buf, u32[:]...)
	binary.LittleEndian.PutUint32(u32[:], b.branchID)
	buf = append(buf, u32[:]...)
	binary.LittleEndian.PutUint32(u32[:], b.expiry)
	buf = append(buf, u32[:]...)

	buf = appendMap(buf, b.deltas)
	buf = appendMap(buf, b.effects)
	buf = appendMap(buf, b.auths)
	return buf
}

// v7InputEffects encodes a count-prefixed list of n (prevout, sequence)
// records with the given filler byte.
func v7InputEffects(n int, fill byte) []byte {
	var buf []byte
	buf = csAppends(buf, uint64(n))
	for i := 0; i < n; i++ {
		var hash [32]byte
		for j := range hash {
			hash[j] = fill
		}
		buf = append(buf, hash[:]...)
		var idx, seq [4]byte
		binary.LittleEndian.PutUint32(idx[:], uint32(i)+1)
		binary.LittleEndian.PutUint32(seq[:], 0xFFFFFFFF)
		buf = append(buf, idx[:]...)
		buf = append(buf, seq[:]...)
	}
	return buf
}

// v7TransparentEffects builds transparent effecting data.
func v7TransparentEffects(vin, vout, pqVin, pqVout int, lockTime uint32) []byte {
	var buf []byte
	buf = append(buf, v7InputEffects(vin, 0x11)...)
	buf = csAppends(buf, uint64(vout))
	for i := 0; i < vout; i++ {
		var v [8]byte
		binary.LittleEndian.PutUint64(v[:], 1000)
		buf = append(buf, v[:]...)
		buf = csAppends(buf, 1)
		buf = append(buf, 0x51)
	}
	buf = append(buf, v7InputEffects(pqVin, 0x22)...)
	buf = csAppends(buf, uint64(pqVout))
	for i := 0; i < pqVout; i++ {
		var v [8]byte
		binary.LittleEndian.PutUint64(v[:], 2000)
		buf = append(buf, v[:]...)
		buf = append(buf, 0x00, 0x00) // format, scheme
		var c [32]byte
		for j := range c {
			c[j] = 0x33
		}
		buf = append(buf, c[:]...)
	}
	if vin > 0 || pqVin > 0 {
		var lt [4]byte
		binary.LittleEndian.PutUint32(lt[:], lockTime)
		buf = append(buf, lt[:]...)
	}
	return buf
}

// v7TransparentAuth builds transparent authorizing data with one
// (sighashInfo, scriptSig) record per input.
func v7TransparentAuth(n int, sighashInfo []byte) []byte {
	if sighashInfo == nil {
		sighashInfo = []byte{0x00}
	}
	var buf []byte
	for i := 0; i < n; i++ {
		buf = csAppends(buf, uint64(len(sighashInfo)))
		buf = append(buf, sighashInfo...)
		buf = csAppends(buf, 1)
		buf = append(buf, 0x51)
	}
	return buf
}

// parseV7Raw parses raw and returns the transaction or the error.
func parseV7Raw(t *testing.T, raw []byte) (*Transaction, error) {
	t.Helper()
	return Parse(bytes.NewReader(raw))
}

func TestParseV7SyntheticValid(t *testing.T) {
	b := newV7TxBuilder()
	b.effect(v7BundleTransparent, 0, v7TransparentEffects(1, 1, 1, 0, 2999990))
	b.auth(v7BundleTransparent, 0, v7TransparentAuth(2, nil))
	raw := b.build()

	tx, err := parseV7Raw(t, raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if tx.Version != TxVersionV7 || tx.ConsensusBranchID != BranchIdNu8 {
		t.Errorf("version/branch = %v/0x%08x, want V7/Nu8", tx.Version, uint32(tx.ConsensusBranchID))
	}
	if tx.LockTime != 2999990 {
		t.Errorf("lock_time = %d, want 2999990", tx.LockTime)
	}
	if got := len(tx.Transparent.Vin) + len(tx.Transparent.PQVin); got != 2 {
		t.Errorf("total inputs = %d, want 2", got)
	}
}

func TestParseV7RetainsUnknownBranchID(t *testing.T) {
	b := newV7TxBuilder()
	b.branchID = 0xDEADBEEF
	b.effect(v7BundleTransparent, 0, v7TransparentEffects(0, 1, 0, 0, 0))
	raw := b.build()

	tx, err := parseV7Raw(t, raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if tx.ConsensusBranchID != BranchId(0xDEADBEEF) {
		t.Errorf("branch id = 0x%08x, want 0xdeadbeef retained verbatim", uint32(tx.ConsensusBranchID))
	}
}

func TestParseV7Rejects(t *testing.T) {
	validTransparent := func() *v7TxBuilder {
		b := newV7TxBuilder()
		b.effect(v7BundleTransparent, 0, v7TransparentEffects(1, 1, 0, 0, 2999990))
		b.auth(v7BundleTransparent, 0, v7TransparentAuth(1, nil))
		return b
	}

	cases := []struct {
		name  string
		build func() *v7TxBuilder
	}{
		{
			name:  "zero branch id",
			build: func() *v7TxBuilder { b := validTransparent(); b.branchID = 0; return b },
		},
		{
			name: "deltas out of order",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.deltas = nil
				b.delta(v7BundleOrchard, 0, 500)
				b.delta(v7BundleSapling, 0, -500) // 2 after 3: out of order
				return b
			},
		},
		{
			name: "duplicate delta type",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.deltas = nil
				b.delta(v7BundleSapling, 0, -500)
				b.delta(v7BundleSapling, 0, 500)
				return b
			},
		},
		{
			name: "zero delta value",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.deltas = nil
				b.delta(v7BundleSapling, 0, 0)
				return b
			},
		},
		{
			name: "variant conflict across maps",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.deltas = nil
				b.delta(v7BundleTransparent, 1, 500) // variant 1 vs effects' variant 0
				return b
			},
		},
		{
			name: "auth without effect",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.auth(v7BundleSapling, 0, []byte{0x01, 0x00})
				return b
			},
		},
		{
			name: "auth variant differs from effect",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.auth(v7BundleTransparent, 1, v7TransparentAuth(1, nil))
				return b
			},
		},
		{
			name: "transparent auth with no inputs",
			build: func() *v7TxBuilder {
				b := newV7TxBuilder()
				b.effect(v7BundleTransparent, 0, v7TransparentEffects(0, 1, 0, 0, 0))
				b.auth(v7BundleTransparent, 0, v7TransparentAuth(1, nil))
				return b
			},
		},
		{
			name: "trailing byte in transparent auth",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.auths = [][]byte{tlv(v7BundleTransparent, 0, append(v7TransparentAuth(1, nil), 0xFF))}
				return b
			},
		},
		{
			name: "sighash variant 0 with associated data",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.auths = [][]byte{tlv(v7BundleTransparent, 0, v7TransparentAuth(1, []byte{0x00, 0x01}))}
				return b
			},
		},
		{
			name: "empty sighashInfo",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.auths = [][]byte{tlv(v7BundleTransparent, 0, v7TransparentAuth(1, []byte{}))}
				return b
			},
		},
		{
			name: "empty transparent effects",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.effects = [][]byte{tlv(v7BundleTransparent, 0, v7TransparentEffects(0, 0, 0, 0, 0))}
				b.auths = nil
				return b
			},
		},
		{
			name: "trailing byte in transparent effects",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.effects = [][]byte{tlv(v7BundleTransparent, 0, append(v7TransparentEffects(1, 1, 0, 0, 1), 0x00))}
				return b
			},
		},
		{
			name: "effects out of order",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.effects = [][]byte{
					tlv(v7BundleSapling, 0, saplingEffectsFixture(1, 0)),
					tlv(v7BundleTransparent, 0, v7TransparentEffects(1, 1, 0, 0, 1)),
				}
				b.auths = [][]byte{tlv(v7BundleTransparent, 0, v7TransparentAuth(1, nil))}
				return b
			},
		},
		{
			name: "reserved orchard flag bits",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.effect(v7BundleOrchard, 0, orchardEffectsFixture(1, 0xFF))
				b.auth(v7BundleOrchard, 0, orchardAuthFixture(1))
				return b
			},
		},
		{
			name: "orchard proof length mismatch",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.effect(v7BundleOrchard, 0, orchardEffectsFixture(2, 0x01))
				b.auth(v7BundleOrchard, 0, orchardAuthFixture(1)) // proof sized for 1 action
				return b
			},
		},
		{
			name: "sapling auth without anchor",
			build: func() *v7TxBuilder {
				b := validTransparent()
				b.effect(v7BundleSapling, 0, saplingEffectsFixture(1, 0))
				// Auth omits the anchor but declares a spend proof.
				b.auth(v7BundleSapling, 0, make([]byte, GrothProofSize))
				return b
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := c.build().build()
			if _, err := parseV7Raw(t, raw); err == nil {
				t.Fatal("Parse succeeded, want error")
			}
		})
	}
}

// saplingEffectsFixture builds v7 Sapling effecting data with nSpends spends
// and nOutputs outputs.
func saplingEffectsFixture(nSpends, nOutputs int) []byte {
	var buf []byte
	buf = csAppends(buf, uint64(nSpends))
	for i := 0; i < nSpends; i++ {
		var f [32]byte
		for j := range f {
			f[j] = byte(0x40 + i)
		}
		buf = append(buf, f[:]...) // cv
		buf = append(buf, f[:]...) // nullifier
		buf = append(buf, f[:]...) // rk
	}
	buf = csAppends(buf, uint64(nOutputs))
	for i := 0; i < nOutputs; i++ {
		var f [32]byte
		for j := range f {
			f[j] = byte(0x60 + i)
		}
		buf = append(buf, f[:]...) // cv
		buf = append(buf, f[:]...) // cmu
		buf = append(buf, f[:]...) // ephemeral key
		buf = append(buf, make([]byte, EncCiphertextSize)...)
		buf = append(buf, make([]byte, OutCiphertextSize)...)
	}
	return buf
}

// orchardEffectsFixture builds v7 Orchard effecting data with n actions and
// the given flags byte.
func orchardEffectsFixture(n int, flags byte) []byte {
	var buf []byte
	buf = csAppends(buf, uint64(n))
	for i := 0; i < n; i++ {
		var f [32]byte
		for j := range f {
			f[j] = byte(0x70 + i)
		}
		buf = append(buf, f[:]...) // cv_net
		buf = append(buf, f[:]...) // nullifier
		buf = append(buf, f[:]...) // rk
		buf = append(buf, f[:]...) // cmx
		buf = append(buf, f[:]...) // ephemeral key
		buf = append(buf, make([]byte, EncCiphertextSize)...)
		buf = append(buf, make([]byte, OutCiphertextSize)...)
	}
	buf = append(buf, flags)
	return buf
}

// orchardAuthFixture builds v7 Orchard authorizing data for n actions: anchor,
// correctly sized proof, n sighash-prefixed signatures, binding signature.
func orchardAuthFixture(n int) []byte {
	var buf []byte
	var anchor [32]byte
	for j := range anchor {
		anchor[j] = 0x80
	}
	buf = append(buf, anchor[:]...)
	proof := make([]byte, v7OrchardProofBaseSize+v7OrchardProofPerActionSize*n)
	buf = csAppends(buf, uint64(len(proof)))
	buf = append(buf, proof...)
	for i := 0; i < n+1; i++ { // n spend sigs + binding sig
		buf = csAppends(buf, 1)
		buf = append(buf, 0x00) // sighash variant 0
		buf = append(buf, make([]byte, 64)...)
	}
	return buf
}

// TestParseV7Truncation rejects every proper prefix of a valid transaction
// across bundle shapes (mirrors upstream's
// v7_truncation_and_trailing_bytes_are_rejected_across_payload_shapes).
func TestParseV7Truncation(t *testing.T) {
	fullTx := func() []byte {
		b := newV7TxBuilder()
		b.delta(v7BundleTransparent, 0, -1000)
		b.delta(v7BundleSapling, 0, 1)
		b.effect(v7BundleTransparent, 0, v7TransparentEffects(1, 1, 1, 0, 2999990))
		b.effect(v7BundleSapling, 0, saplingEffectsFixture(1, 1))
		b.auth(v7BundleTransparent, 0, v7TransparentAuth(2, nil))
		var auth []byte
		var anchor [32]byte
		auth = append(auth, anchor[:]...)
		auth = append(auth, make([]byte, GrothProofSize)...)
		auth = csAppends(auth, 1)
		auth = append(auth, 0x00)
		auth = append(auth, make([]byte, 64)...)
		auth = append(auth, make([]byte, GrothProofSize)...)
		auth = csAppends(auth, 1)
		auth = append(auth, 0x00)
		auth = append(auth, make([]byte, 64)...)
		b.auth(v7BundleSapling, 0, auth)
		b.effect(v7BundleOrchard, 0, orchardEffectsFixture(2, 0x01))
		b.auth(v7BundleOrchard, 0, orchardAuthFixture(2))
		return b.build()
	}

	raw := fullTx()
	// Sanity: the complete transaction parses.
	if _, err := parseV7Raw(t, raw); err != nil {
		t.Fatalf("full transaction failed to parse: %v", err)
	}
	for cut := 0; cut < len(raw); cut++ {
		if _, err := Parse(bytes.NewReader(raw[:cut])); err == nil {
			t.Fatalf("prefix of %d/%d bytes parsed successfully, want error", cut, len(raw))
		}
	}
}

func TestParseV7SaplingBundle(t *testing.T) {
	b := newV7TxBuilder()
	b.delta(v7BundleSapling, 0, -12345)
	b.effect(v7BundleSapling, 0, saplingEffectsFixture(2, 1))

	// Auth: anchor + 2 spend proofs + 2 sigs + 1 output proof + binding sig,
	// in wire order.
	var auth []byte
	var anchor [32]byte
	for j := range anchor {
		anchor[j] = 0x90
	}
	auth = append(auth, anchor[:]...)
	auth = append(auth, make([]byte, 2*GrothProofSize)...)
	sig := func() {
		auth = csAppends(auth, 1)
		auth = append(auth, 0x00)
		for j := 0; j < 64; j++ {
			auth = append(auth, 0xAA)
		}
	}
	for i := 0; i < 2; i++ { // spend sigs
		sig()
	}
	auth = append(auth, make([]byte, GrothProofSize)...) // output proof
	sig()                                                // binding sig
	b.auth(v7BundleSapling, 0, auth)

	raw := b.build()
	tx, err := parseV7Raw(t, raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if tx.Sapling == nil {
		t.Fatal("sapling bundle = nil, want non-nil")
	}
	if got := len(tx.Sapling.Spends); got != 2 {
		t.Errorf("spends = %d, want 2", got)
	}
	if got := len(tx.Sapling.Outputs); got != 1 {
		t.Errorf("outputs = %d, want 1", got)
	}
	if tx.Sapling.ValueBalance != -12345 {
		t.Errorf("value_balance = %d, want -12345 (from mValuePoolDeltas)", tx.Sapling.ValueBalance)
	}
	if tx.Sapling.Anchor == nil {
		t.Error("anchor = nil, want non-nil")
	}
	if tx.Sapling.BindingSig == ([64]byte{}) {
		t.Error("binding sig zero, want populated")
	}
	if tx.Sapling.V7Auth == nil {
		t.Fatal("V7Auth = nil, want non-nil")
	}
	if len(tx.Sapling.V7Auth.SpendProofs) != 2 || len(tx.Sapling.V7Auth.OutputProofs) != 1 {
		t.Errorf("proofs = %d/%d, want 2/1", len(tx.Sapling.V7Auth.SpendProofs), len(tx.Sapling.V7Auth.OutputProofs))
	}
	if len(tx.Sapling.V7Auth.SpendAuthSigs) != 2 {
		t.Errorf("spend auth sigs = %d, want 2", len(tx.Sapling.V7Auth.SpendAuthSigs))
	}
	if len(tx.Sapling.V7Auth.BindingSig.SighashInfo) != 1 || tx.Sapling.V7Auth.BindingSig.SighashInfo[0] != 0 {
		t.Errorf("binding sighashInfo = %v, want [0x00]", tx.Sapling.V7Auth.BindingSig.SighashInfo)
	}
}

func TestParseV7OrchardAndIronwoodBundles(t *testing.T) {
	b := newV7TxBuilder()
	b.delta(v7BundleOrchard, 0, 100)
	b.delta(v7BundleIronwood, 0, -200)
	b.effect(v7BundleOrchard, 0, orchardEffectsFixture(1, 0x01))
	b.effect(v7BundleIronwood, 0, orchardEffectsFixture(2, 0x03))
	b.auth(v7BundleOrchard, 0, orchardAuthFixture(1))
	b.auth(v7BundleIronwood, 0, orchardAuthFixture(2))

	raw := b.build()
	tx, err := parseV7Raw(t, raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if tx.Orchard == nil || tx.Ironwood == nil {
		t.Fatal("orchard/ironwood bundle nil, want non-nil")
	}
	if len(tx.Orchard.Actions) != 1 {
		t.Errorf("orchard actions = %d, want 1", len(tx.Orchard.Actions))
	}
	if len(tx.Ironwood.Actions) != 2 {
		t.Errorf("ironwood actions = %d, want 2", len(tx.Ironwood.Actions))
	}
	if tx.Orchard.ValueBalance != 100 || tx.Ironwood.ValueBalance != -200 {
		t.Errorf("value balances = %d/%d, want 100/-200", tx.Orchard.ValueBalance, tx.Ironwood.ValueBalance)
	}
	if tx.Orchard.Flags != 0x01 || tx.Ironwood.Flags != 0x03 {
		t.Errorf("flags = %x/%x, want 1/3", tx.Orchard.Flags, tx.Ironwood.Flags)
	}
	if len(tx.Orchard.V7Auth.SpendAuthSigs) != 1 || len(tx.Ironwood.V7Auth.SpendAuthSigs) != 2 {
		t.Errorf("auth sigs = %d/%d, want 1/2",
			len(tx.Orchard.V7Auth.SpendAuthSigs), len(tx.Ironwood.V7Auth.SpendAuthSigs))
	}
	// Proof lengths must match the action counts.
	if len(tx.Orchard.Proof) != v7OrchardProofBaseSize+v7OrchardProofPerActionSize*1 {
		t.Errorf("orchard proof len = %d, want %d", len(tx.Orchard.Proof), v7OrchardProofBaseSize+v7OrchardProofPerActionSize)
	}
	if len(tx.Ironwood.Proof) != v7OrchardProofBaseSize+v7OrchardProofPerActionSize*2 {
		t.Errorf("ironwood proof len = %d, want %d", len(tx.Ironwood.Proof), v7OrchardProofBaseSize+2*v7OrchardProofPerActionSize)
	}
}

func TestParseV7OpaqueBundlesSkipped(t *testing.T) {
	// Coinbase, fee, ZIP 233 NSM, and unknown bundle types/variants are
	// skipped without error.
	b := newV7TxBuilder()
	b.delta(v7BundleFee, 0, -77)
	b.effect(v7BundleTransparent, 0, v7TransparentEffects(0, 1, 0, 0, 0))
	b.effect(v7BundleCoinbase, 0, []byte{0xDE, 0xAD, 0xBE, 0xEF})
	b.effect(v7BundleSapling, 7, []byte{}) // known type, unknown variant
	b.effect(v7BundleFee, 0, []byte{0x01})
	b.effect(v7BundleZip233NSM, 0, []byte{0x02})
	b.effect(99, 0, []byte{0x03}) // unregistered type
	b.auth(v7BundleCoinbase, 0, []byte{0x01, 0x02})
	b.auth(99, 0, []byte{0x03})

	raw := b.build()
	tx, err := parseV7Raw(t, raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if tx.Transparent == nil || len(tx.Transparent.Vout) != 1 {
		t.Errorf("transparent = %v, want 1 output", tx.Transparent)
	}
	if tx.Sapling != nil || tx.Orchard != nil {
		t.Error("shielded bundles present, want none")
	}
}
