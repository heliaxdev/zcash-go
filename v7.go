package zcash

import (
	"bytes"
	"fmt"
	"io"
)

// Version 7 transaction parsing (ZIP 248), introduced by NU8 (Bonsai).
//
// A v7 transaction has no top-level lock time; the transparent lock time
// travels inside the transparent bundle. After the header fields (version,
// version group id, consensus branch id, expiry height) follow three
// CompactSize-counted maps keyed by bundle type:
//
//	mValuePoolDeltas: (bundleType, bundleVariant, i64 value-pool delta)
//	mEffectBundles:   (bundleType, bundleVariant, payloadLen, payload)
//	mAuthBundles:     (bundleType, bundleVariant, payloadLen, payload)
//
// Within each map, entries appear in strictly increasing bundleType order, a
// bundle type appears at most once per map with a single variant across all
// three maps, and every authorizing entry must have a corresponding effecting
// entry with the same variant (auth ⊆ effect). Shielded value balances are
// not encoded in the bundles: they come from the mValuePoolDeltas entries.
//
// Reference: zcash_primitives/src/transaction/bytes/v7.rs.

// v7 bundle types (ZIP 248 Transaction Bundle Type Registry).
const (
	v7BundleTransparent = 0
	v7BundleCoinbase    = 1
	v7BundleSapling     = 2
	v7BundleOrchard     = 3
	v7BundleIronwood    = 4
	v7BundleFee         = 5 // ZIP 2002
	v7BundleZip233NSM   = 6 // ZIP 233
)

const (
	// v7OrchardProofBaseSize and v7OrchardProofPerActionSize give the encoded
	// Halo2 proof length of a v7 Orchard/Ironwood bundle:
	// 2720 + 2272·nActions.
	v7OrchardProofBaseSize      = 2720
	v7OrchardProofPerActionSize = 2272

	// v7FlagsMask is the mask of defined bits in the v7 Orchard/Ironwood
	// bundle flags byte; reserved bits must be zero.
	v7FlagsMask = 0b0000_0111

	// v7MaxBundlePayload bounds each bundle map payload (zcash_protocol
	// MAX_BLOCK_BYTES).
	v7MaxBundlePayload = 2_000_000
)

// v7BundleID identifies one entry of a v7 bundle map.
type v7BundleID struct {
	bundleType    uint64
	bundleVariant uint64
}

// v7ValuePoolDelta is one mValuePoolDeltas entry.
type v7ValuePoolDelta struct {
	id    v7BundleID
	value int64
}

// v7BundleEntry is one mEffectBundles/mAuthBundles entry: a TLV whose payload
// has been read but (for opaque bundles) not interpreted.
type v7BundleEntry struct {
	id      v7BundleID
	payload []byte
}

// parseV7 parses a v7 (ZIP 248) transaction body. The header fields (version
// and version group id) have already been consumed by Parse.
func parseV7(r io.Reader) (*Transaction, error) {
	tx := &Transaction{Version: TxVersionV7}

	// nConsensusBranchId: unlike v5/v6, v7 only requires a nonzero value;
	// unrecognized identifiers are retained verbatim so that parsing keeps
	// working after future network upgrades.
	branchRaw, err := readU32LE(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read v7 consensus_branch_id: %w", err)
	}
	if branchRaw == 0 {
		return nil, fmt.Errorf("zcash: v7 consensus branch id must be nonzero")
	}
	if bid, ok := branchIdFromU32(branchRaw); ok {
		tx.ConsensusBranchID = bid
	} else {
		tx.ConsensusBranchID = BranchId(branchRaw)
	}

	tx.ExpiryHeight, err = readU32LE(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read v7 expiry_height: %w", err)
	}

	deltas, err := readV7ValuePoolDeltas(r)
	if err != nil {
		return nil, err
	}
	effects, err := readV7BundleMap(r, "mEffectBundles")
	if err != nil {
		return nil, err
	}
	auths, err := readV7BundleMap(r, "mAuthBundles")
	if err != nil {
		return nil, err
	}
	if err := validateV7Maps(deltas, effects, auths); err != nil {
		return nil, err
	}

	for _, entry := range effects {
		if err := applyV7Effects(tx, entry, deltas); err != nil {
			return nil, err
		}
	}
	for _, entry := range auths {
		if err := applyV7Auth(tx, entry); err != nil {
			return nil, err
		}
	}
	return tx, nil
}

// readV7ValuePoolDeltas reads the mValuePoolDeltas map: a CompactSize count of
// (bundleType, bundleVariant, i64) entries in strictly increasing bundleType
// order, each with a nonzero value.
func readV7ValuePoolDeltas(r io.Reader) ([]v7ValuePoolDelta, error) {
	count, err := readCompactSize(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read mValuePoolDeltas count: %w", err)
	}
	deltas := make([]v7ValuePoolDelta, 0, min(count, 8))
	var lastType uint64
	for i := uint64(0); i < count; i++ {
		id, err := readV7BundleID(r, "mValuePoolDeltas")
		if err != nil {
			return nil, err
		}
		if i > 0 && id.bundleType <= lastType {
			return nil, fmt.Errorf("zcash: v7 mValuePoolDeltas is not in strictly increasing bundleType order")
		}
		lastType = id.bundleType
		value, err := readI64LE(r)
		if err != nil {
			return nil, fmt.Errorf("failed to read mValuePoolDeltas[%d] value: %w", i, err)
		}
		if value == 0 {
			return nil, fmt.Errorf("zcash: v7 mValuePoolDeltas[%d] value is zero", i)
		}
		deltas = append(deltas, v7ValuePoolDelta{id: id, value: value})
	}
	return deltas, nil
}

// readV7BundleMap reads one of the v7 bundle data maps (mEffectBundles or
// mAuthBundles): a CompactSize count of (bundleType, bundleVariant,
// payloadLen, payload) TLV entries in strictly increasing bundleType order.
func readV7BundleMap(r io.Reader, name string) ([]v7BundleEntry, error) {
	count, err := readCompactSize(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s count: %w", name, err)
	}
	entries := make([]v7BundleEntry, 0, min(count, 8))
	var lastType uint64
	for i := uint64(0); i < count; i++ {
		id, err := readV7BundleID(r, name)
		if err != nil {
			return nil, err
		}
		if i > 0 && id.bundleType <= lastType {
			return nil, fmt.Errorf("zcash: v7 %s is not in strictly increasing bundleType order", name)
		}
		lastType = id.bundleType

		payloadLen, err := readCompactSize(r)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s[%d] payload length: %w", name, i, err)
		}
		if payloadLen > v7MaxBundlePayload {
			return nil, fmt.Errorf(
				"zcash: v7 %s[%d] payload length %d exceeds maximum %d",
				name, i, payloadLen, v7MaxBundlePayload,
			)
		}
		payload, err := readBytes(r, int(payloadLen))
		if err != nil {
			return nil, fmt.Errorf("failed to read %s[%d] payload (%d bytes): %w", name, i, payloadLen, err)
		}
		entries = append(entries, v7BundleEntry{id: id, payload: payload})
	}
	return entries, nil
}

// readV7BundleID reads one (bundleType, bundleVariant) identifier.
func readV7BundleID(r io.Reader, name string) (v7BundleID, error) {
	bundleType, err := readCompactSize(r)
	if err != nil {
		return v7BundleID{}, fmt.Errorf("failed to read %s bundleType: %w", name, err)
	}
	bundleVariant, err := readCompactSize(r)
	if err != nil {
		return v7BundleID{}, fmt.Errorf("failed to read %s bundleVariant: %w", name, err)
	}
	return v7BundleID{bundleType: bundleType, bundleVariant: bundleVariant}, nil
}

// validateV7Maps checks the cross-map structural invariants of a v7 body:
// each bundle type appears with a single variant across all three maps, and
// every authorizing entry has a corresponding effecting entry with the same
// variant.
func validateV7Maps(deltas []v7ValuePoolDelta, effects, auths []v7BundleEntry) error {
	variants := make(map[uint64]uint64, len(deltas)+len(effects)+len(auths))
	for _, d := range deltas {
		if err := insertV7Variant(variants, d.id); err != nil {
			return err
		}
	}
	for _, e := range effects {
		if err := insertV7Variant(variants, e.id); err != nil {
			return err
		}
	}
	for _, a := range auths {
		if err := insertV7Variant(variants, a.id); err != nil {
			return err
		}
		effect, ok := findV7Entry(effects, a.id.bundleType)
		if !ok {
			return fmt.Errorf("zcash: v7 mAuthBundles[%d] has no corresponding mEffectBundles entry", a.id.bundleType)
		}
		if effect.id.bundleVariant != a.id.bundleVariant {
			return fmt.Errorf(
				"zcash: v7 mAuthBundles[%d] and mEffectBundles[%d] bundle variants differ",
				a.id.bundleType, a.id.bundleType,
			)
		}
	}
	return nil
}

// insertV7Variant records a bundle type's variant, rejecting conflicts.
func insertV7Variant(variants map[uint64]uint64, id v7BundleID) error {
	if existing, ok := variants[id.bundleType]; ok {
		if existing != id.bundleVariant {
			return fmt.Errorf("zcash: v7 bundle type %d appears with more than one variant", id.bundleType)
		}
		return nil
	}
	variants[id.bundleType] = id.bundleVariant
	return nil
}

// findV7Entry returns the entry for bundleType, or ok=false. Entries are in
// strictly increasing bundleType order, so a scan is sufficient.
func findV7Entry(entries []v7BundleEntry, bundleType uint64) (v7BundleEntry, bool) {
	for _, e := range entries {
		if e.id.bundleType == bundleType {
			return e, true
		}
	}
	return v7BundleEntry{}, false
}

// findV7Delta returns the value pool delta for bundleType, or 0 with ok=false.
func findV7Delta(deltas []v7ValuePoolDelta, bundleType uint64) (int64, bool) {
	for _, d := range deltas {
		if d.id.bundleType == bundleType {
			return d.value, true
		}
	}
	return 0, false
}

// applyV7Effects decodes one mEffectBundles entry into tx. Recognized
// effecting codecs (bundle variant 0 of the transparent, Sapling, Orchard and
// Ironwood types) must parse canonically and consume their payload exactly;
// every other entry (coinbase, fee, ZIP 233 NSM, unknown types and variants)
// is skipped opaquely.
func applyV7Effects(tx *Transaction, entry v7BundleEntry, deltas []v7ValuePoolDelta) error {
	if entry.id.bundleVariant != 0 {
		return nil // unknown variant: no effecting codec
	}
	switch entry.id.bundleType {
	case v7BundleTransparent:
		bundle, lockTime, err := readV7TransparentEffects(entry.payload)
		if err != nil {
			return err
		}
		tx.Transparent = bundle
		tx.LockTime = lockTime
		return nil
	case v7BundleSapling:
		bundle, err := readV7SaplingEffects(entry.payload)
		if err != nil {
			return err
		}
		bundle.ValueBalance, _ = findV7Delta(deltas, v7BundleSapling)
		tx.Sapling = bundle
		return nil
	case v7BundleOrchard, v7BundleIronwood:
		bundle, err := readV7OrchardEffects(entry.payload)
		if err != nil {
			return err
		}
		bundle.ValueBalance, _ = findV7Delta(deltas, entry.id.bundleType)
		if entry.id.bundleType == v7BundleIronwood {
			tx.Ironwood = bundle
		} else {
			tx.Orchard = bundle
		}
		return nil
	default:
		// Coinbase, fee (ZIP 2002), ZIP 233 NSM, and unregistered bundle
		// types have no effecting codec we need to interpret. NB: upstream
		// additionally rejects non-canonical variant-0 coinbase payloads
		// here; an indexer that skips coinbase transactions does not need
		// that check.
		return nil
	}
}

// applyV7Auth decodes one mAuthBundles entry against the corresponding
// effecting bundle. Recognized authorizing codecs (bundle variant 0 of the
// transparent, Sapling, Orchard and Ironwood types) must parse canonically;
// every other entry is skipped opaquely.
func applyV7Auth(tx *Transaction, entry v7BundleEntry) error {
	if entry.id.bundleVariant != 0 {
		return nil // unknown variant: no authorizing codec
	}
	switch entry.id.bundleType {
	case v7BundleTransparent:
		if tx.Transparent == nil {
			return fmt.Errorf("zcash: v7 transparent authorizing data has no corresponding effecting data")
		}
		return readV7TransparentAuth(entry.payload, tx.Transparent)
	case v7BundleSapling:
		if tx.Sapling == nil {
			return fmt.Errorf("zcash: v7 Sapling authorizing data has no corresponding effecting data")
		}
		return readV7SaplingAuth(entry.payload, tx.Sapling)
	case v7BundleOrchard:
		if tx.Orchard == nil {
			return fmt.Errorf("zcash: v7 Orchard authorizing data has no corresponding effecting data")
		}
		return readV7OrchardAuth(entry.payload, tx.Orchard)
	case v7BundleIronwood:
		if tx.Ironwood == nil {
			return fmt.Errorf("zcash: v7 Ironwood authorizing data has no corresponding effecting data")
		}
		return readV7OrchardAuth(entry.payload, tx.Ironwood)
	default:
		// Coinbase and all other opaque effecting bundles: their authorizing
		// data (if any) is opaque too.
		return nil
	}
}

// readV7TransparentEffects reads the v7 transparent effecting data: four
// count-prefixed lists (legacy inputs, legacy outputs, PQ inputs, PQ outputs),
// followed by the lock time if either input list is nonempty. It returns the
// bundle and the lock time.
func readV7TransparentEffects(payload []byte) (*TransparentBundle, uint32, error) {
	r := bytes.NewReader(payload)

	vin, err := readV7InputEffects(r)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read v7 transparent vin: %w", err)
	}
	voutCount, err := readCompactSize(r)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read v7 transparent vout count: %w", err)
	}
	vout := make([]TxOut, voutCount)
	for i := range vout {
		vout[i], err = readTxOut(r)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to read v7 transparent vout[%d]: %w", i, err)
		}
	}
	pqVin, err := readV7InputEffects(r)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read v7 transparent PQ vin: %w", err)
	}

	pqVoutCount, err := readCompactSize(r)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read v7 transparent PQ vout count: %w", err)
	}
	pqVout := make([]PqTxOut, pqVoutCount)
	for i := range pqVout {
		pqVout[i], err = readV7PqTxOut(r)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to read v7 transparent PQ vout[%d]: %w", i, err)
		}
	}

	// The lock time travels with the effecting data and is present iff either
	// input list is nonempty.
	var lockTime uint32
	if len(vin) > 0 || len(pqVin) > 0 {
		lockTime, err = readU32LE(r)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to read v7 transparent lock_time: %w", err)
		}
	}

	if err := requireV7PayloadConsumed(r, "v7 transparent effecting data"); err != nil {
		return nil, 0, err
	}

	if len(vin) == 0 && len(vout) == 0 && len(pqVin) == 0 && len(pqVout) == 0 {
		return nil, 0, fmt.Errorf("zcash: empty v7 transparent effecting data must be omitted")
	}
	bundle := &TransparentBundle{
		Vin:    vin,
		Vout:   vout,
		PQVin:  pqVin,
		PQVout: pqVout,
	}
	if len(bundle.Vout) == 0 {
		bundle.Vout = nil
	}
	if len(bundle.PQVin) == 0 {
		bundle.PQVin = nil
	}
	if len(bundle.PQVout) == 0 {
		bundle.PQVout = nil
	}
	return bundle, lockTime, nil
}

// readV7InputEffects reads one count-prefixed list of v7 input effecting
// records (prevout + sequence, no scriptSig).
func readV7InputEffects(r io.Reader) ([]TxIn, error) {
	count, err := readCompactSize(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read input count: %w", err)
	}
	inputs := make([]TxIn, count)
	for i := range inputs {
		inputs[i].Prevout, err = readOutPoint(r)
		if err != nil {
			return nil, fmt.Errorf("failed to read input[%d] prevout: %w", i, err)
		}
		inputs[i].Sequence, err = readU32LE(r)
		if err != nil {
			return nil, fmt.Errorf("failed to read input[%d] sequence: %w", i, err)
		}
	}
	if len(inputs) == 0 {
		return nil, nil
	}
	return inputs, nil
}

// readV7PqTxOut reads one PQ output: amount, format byte, scheme byte,
// 32-byte commitment.
func readV7PqTxOut(r io.Reader) (PqTxOut, error) {
	var out PqTxOut
	value, err := readI64LE(r)
	if err != nil {
		return out, fmt.Errorf("failed to read PQ output value: %w", err)
	}
	out.Value = value
	out.Format, err = readByte(r)
	if err != nil {
		return out, fmt.Errorf("failed to read PQ output format: %w", err)
	}
	out.Scheme, err = readByte(r)
	if err != nil {
		return out, fmt.Errorf("failed to read PQ output scheme: %w", err)
	}
	out.Commitment, err = readFixed32(r)
	if err != nil {
		return out, fmt.Errorf("failed to read PQ output commitment: %w", err)
	}
	return out, nil
}

// readV7TransparentAuth reads the v7 transparent authorizing data: one
// (sighashInfo, scriptSig) record per legacy input followed by one per PQ
// input, counts taken from the effecting data.
func readV7TransparentAuth(payload []byte, bundle *TransparentBundle) error {
	r := bytes.NewReader(payload)
	inputCount := len(bundle.Vin) + len(bundle.PQVin)
	if inputCount == 0 {
		return fmt.Errorf("zcash: v7 transparent authorizing data with no inputs must be omitted")
	}

	record := func(in *TxIn, label string, i int) error {
		sighashInfo, err := readSighashInfo(r)
		if err != nil {
			return fmt.Errorf("failed to read %s[%d] sighashInfo: %w", label, i, err)
		}
		in.SighashInfo = sighashInfo
		in.ScriptSig, err = readScript(r)
		if err != nil {
			return fmt.Errorf("failed to read %s[%d] scriptSig: %w", label, i, err)
		}
		return nil
	}
	for i := range bundle.Vin {
		if err := record(&bundle.Vin[i], "vin", i); err != nil {
			return err
		}
	}
	for i := range bundle.PQVin {
		if err := record(&bundle.PQVin[i], "PQ vin", i); err != nil {
			return err
		}
	}
	return requireV7PayloadConsumed(r, "v7 transparent authorizing data")
}

// readV7SaplingEffects reads the v7 Sapling effecting data: count-prefixed
// spends (cv, nullifier, rk) and outputs (cv, cmu, ephemeral key, ciphertexts),
// identical to their v5 payload fields.
func readV7SaplingEffects(payload []byte) (*SaplingBundle, error) {
	r := bytes.NewReader(payload)
	nSpends, err := readCompactSize(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read v7 sapling spends count: %w", err)
	}
	spends := make([]SaplingSpend, nSpends)
	for i := range spends {
		s := &spends[i]
		if s.Cv, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 sapling spend[%d] cv: %w", i, err)
		}
		if s.Nullifier, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 sapling spend[%d] nullifier: %w", i, err)
		}
		if s.Rk, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 sapling spend[%d] rk: %w", i, err)
		}
	}
	nOutputs, err := readCompactSize(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read v7 sapling outputs count: %w", err)
	}
	outputs := make([]SaplingOutput, nOutputs)
	for i := range outputs {
		o := &outputs[i]
		if o.Cv, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 sapling output[%d] cv: %w", i, err)
		}
		if o.Cmu, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 sapling output[%d] cmu: %w", i, err)
		}
		if o.EphemeralKey, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 sapling output[%d] ephemeral key: %w", i, err)
		}
		if _, err = io.ReadFull(r, o.EncCiphertext[:]); err != nil {
			return nil, fmt.Errorf("failed to read v7 sapling output[%d] enc_ciphertext: %w", i, err)
		}
		if _, err = io.ReadFull(r, o.OutCiphertext[:]); err != nil {
			return nil, fmt.Errorf("failed to read v7 sapling output[%d] out_ciphertext: %w", i, err)
		}
	}
	if err := requireV7PayloadConsumed(r, "v7 Sapling effecting data"); err != nil {
		return nil, err
	}
	if nSpends == 0 && nOutputs == 0 {
		return nil, fmt.Errorf("zcash: empty v7 Sapling effecting data must be omitted")
	}
	if nOutputs == 0 {
		outputs = nil
	}
	return &SaplingBundle{Spends: spends, Outputs: outputs}, nil
}

// readV7SaplingAuth reads the v7 Sapling authorizing data against the
// effecting data: a bundle-wide anchor iff there are spends, then
// nSpends Groth16 proofs, nSpends sighash-prefixed signatures, nOutputs
// Groth16 proofs, and the binding signature. Count prefixes are absent: the
// counts come from the effecting data.
func readV7SaplingAuth(payload []byte, bundle *SaplingBundle) error {
	r := bytes.NewReader(payload)
	auth := &SaplingAuthV7{
		SpendProofs:   make([][]byte, len(bundle.Spends)),
		SpendAuthSigs: make([]SighashSig, len(bundle.Spends)),
		OutputProofs:  make([][]byte, len(bundle.Outputs)),
	}

	if len(bundle.Spends) > 0 {
		anchor, err := readFixed32(r)
		if err != nil {
			return fmt.Errorf("failed to read v7 sapling anchor: %w", err)
		}
		bundle.Anchor = &anchor
	}
	for i := range auth.SpendProofs {
		proof, err := readBytes(r, GrothProofSize)
		if err != nil {
			return fmt.Errorf("failed to read v7 sapling spend[%d] zkproof: %w", i, err)
		}
		auth.SpendProofs[i] = proof
	}
	for i := range auth.SpendAuthSigs {
		sig, err := readSighashSig(r)
		if err != nil {
			return fmt.Errorf("failed to read v7 sapling spend[%d] auth sig: %w", i, err)
		}
		auth.SpendAuthSigs[i] = sig
		bundle.Spends[i].SpendAuthSig = sig.Sig
	}
	for i := range auth.OutputProofs {
		proof, err := readBytes(r, GrothProofSize)
		if err != nil {
			return fmt.Errorf("failed to read v7 sapling output[%d] zkproof: %w", i, err)
		}
		auth.OutputProofs[i] = proof
	}
	bindingSig, err := readSighashSig(r)
	if err != nil {
		return fmt.Errorf("failed to read v7 sapling binding sig: %w", err)
	}
	auth.BindingSig = bindingSig
	bundle.BindingSig = bindingSig.Sig
	bundle.V7Auth = auth

	return requireV7PayloadConsumed(r, "v7 Sapling authorizing data")
}

// readV7OrchardEffects reads the v7 Orchard/Ironwood effecting data:
// count-prefixed actions (identical to their v5/v6 payload fields) followed by
// the flags byte.
func readV7OrchardEffects(payload []byte) (*OrchardBundle, error) {
	r := bytes.NewReader(payload)
	nActions, err := readCompactSize(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read v7 orchard actions count: %w", err)
	}
	actions := make([]OrchardAction, nActions)
	for i := range actions {
		a := &actions[i]
		if a.CvNet, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 orchard action[%d] cv_net: %w", i, err)
		}
		if a.Nullifier, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 orchard action[%d] nullifier: %w", i, err)
		}
		if a.Rk, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 orchard action[%d] rk: %w", i, err)
		}
		if a.Cmx, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 orchard action[%d] cmx: %w", i, err)
		}
		if a.EphemeralKey, err = readFixed32(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 orchard action[%d] ephemeral key: %w", i, err)
		}
		if _, err = io.ReadFull(r, a.EncCiphertext[:]); err != nil {
			return nil, fmt.Errorf("failed to read v7 orchard action[%d] enc_ciphertext: %w", i, err)
		}
		if _, err = io.ReadFull(r, a.OutCiphertext[:]); err != nil {
			return nil, fmt.Errorf("failed to read v7 orchard action[%d] out_ciphertext: %w", i, err)
		}
	}
	var bundle OrchardBundle
	if nActions > 0 {
		if bundle.Flags, err = readByte(r); err != nil {
			return nil, fmt.Errorf("failed to read v7 orchard flags: %w", err)
		}
		if bundle.Flags&^byte(v7FlagsMask) != 0 {
			return nil, fmt.Errorf("zcash: reserved v7 orchard flag bits must be zero")
		}
	}
	if err := requireV7PayloadConsumed(r, "v7 Orchard effecting data"); err != nil {
		return nil, err
	}
	if nActions == 0 {
		return nil, fmt.Errorf("zcash: empty v7 Orchard effecting data must be omitted")
	}
	bundle.Actions = actions
	return &bundle, nil
}

// readV7OrchardAuth reads the v7 Orchard/Ironwood authorizing data against the
// effecting data: the anchor, the CompactSize-prefixed Halo2 proof (exactly
// 2720+2272·nActions bytes), one sighash-prefixed signature per action, and
// the binding signature.
func readV7OrchardAuth(payload []byte, bundle *OrchardBundle) error {
	r := bytes.NewReader(payload)
	auth := &OrchardAuthV7{
		SpendAuthSigs: make([]SighashSig, len(bundle.Actions)),
	}

	anchor, err := readFixed32(r)
	if err != nil {
		return fmt.Errorf("failed to read v7 orchard anchor: %w", err)
	}
	bundle.Anchor = anchor

	proofLen, err := readCompactSize(r)
	if err != nil {
		return fmt.Errorf("failed to read v7 orchard proof length: %w", err)
	}
	expectedProofLen := v7OrchardProofBaseSize + v7OrchardProofPerActionSize*len(bundle.Actions)
	if uint64(expectedProofLen) != proofLen {
		return fmt.Errorf(
			"zcash: v7 orchard proof length %d does not correspond to %d actions (want %d)",
			proofLen, len(bundle.Actions), expectedProofLen,
		)
	}
	if bundle.Proof, err = readBytes(r, int(proofLen)); err != nil {
		return fmt.Errorf("failed to read v7 orchard proof body (%d bytes): %w", proofLen, err)
	}

	for i := range auth.SpendAuthSigs {
		sig, err := readSighashSig(r)
		if err != nil {
			return fmt.Errorf("failed to read v7 orchard action[%d] auth sig: %w", i, err)
		}
		auth.SpendAuthSigs[i] = sig
		bundle.Actions[i].SpendAuthSig = sig.Sig
	}
	bindingSig, err := readSighashSig(r)
	if err != nil {
		return fmt.Errorf("failed to read v7 orchard binding sig: %w", err)
	}
	auth.BindingSig = bindingSig
	bundle.BindingSig = bindingSig.Sig
	bundle.V7Auth = auth

	return requireV7PayloadConsumed(r, "v7 Orchard authorizing data")
}

// readSighashInfo reads a CompactSize-prefixed sighashInfo field (ZIP 248 §
// Sighash variants): a sighashVariant byte followed by the associated data the
// variant requires. Variant 0 must have empty associated data; nonzero
// variants are retained verbatim.
func readSighashInfo(r io.Reader) ([]byte, error) {
	n, err := readCompactSize(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read sighashInfo length: %w", err)
	}
	b, err := readBytes(r, int(n))
	if err != nil {
		return nil, fmt.Errorf("failed to read sighashInfo body (%d bytes): %w", n, err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("zcash: sighashInfo has no sighash variant")
	}
	if b[0] == 0 && len(b) > 1 {
		return nil, fmt.Errorf("zcash: sighashInfo for sighash variant 0 has associated data")
	}
	return b, nil
}

// readSighashSig reads a v7 signature: a sighashInfo field followed by the
// 64-byte signature.
func readSighashSig(r io.Reader) (SighashSig, error) {
	sighashInfo, err := readSighashInfo(r)
	if err != nil {
		return SighashSig{}, err
	}
	sig, err := readFixed64(r)
	if err != nil {
		return SighashSig{}, fmt.Errorf("failed to read signature: %w", err)
	}
	return SighashSig{SighashInfo: sighashInfo, Sig: sig}, nil
}

// requireV7PayloadConsumed rejects trailing bytes after a recognized v7
// payload.
func requireV7PayloadConsumed(r *bytes.Reader, field string) error {
	if r.Len() > 0 {
		return fmt.Errorf("zcash: trailing bytes in %s", field)
	}
	return nil
}
