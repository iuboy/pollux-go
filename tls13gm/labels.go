package tls13gm

// TLS 1.3 key schedule label constants per RFC 8446 Section 7.1.
// These labels are used with HKDF-Expand-Label in the key derivation pipeline.
const (
	// labelDerived is used to derive the next secret in the key schedule.
	labelDerived = "derived"

	// labelFinished is used for the Finished message verify_data.
	labelFinished = "finished"

	// labelResumption derives the resumption PSK from the resumption master
	// secret: HKDF-Expand-Label(RMS, labelResumption, ticket_nonce, Hash.length).
	//
	// Naming note: this is "labelResumption" (not "LabelResPsk") for historical
	// readability; it does NOT correspond to labelResumptionMaster ("res master")
	// — the two operate at different stages of the key schedule. If you see
	// "labelResumption" in code, it means the PSK derivation step; if you see
	// "labelResumptionMaster", it means the RMS derivation step.
	//
	// ⚠ NON-STANDARD — BabaSSL/Tongsuo deviation from RFC 8446 §7.1.
	// RFC 8446 §7.1 specifies "res psk":
	//   PSK = HKDF-Expand-Label(RMS, "res psk", ticket_nonce, Hash.length)
	// BabaSSL/Tongsuo (the standard GM peer for Route C) uses "resumption"
	// instead — verified at ssl/statem/statem_srvr.c:4260 in the Tongsuo tree
	// (nonce_label = "resumption") via source-level diagnosis. Source-level
	// comparison of the full binder chain confirmed: SM3(transcript1), RMS, and
	// the binder transcript hash all match byte-for-byte between pollux and
	// Tongsuo; the ONLY divergence is this PSK-derivation label, which cascades
	// to early_secret/binder_key/finished_key/binder. All other Tongsuo HKDF
	// labels are RFC-standard (verified against ssl/tls13_enc.c).
	//
	// pollux adopts Tongsuo's "resumption" for interoperability. This is the
	// ONLY non-RFC label in tls13gm, and it is the DEFAULT (the zero value of
	// ResumptionPSKMode) so that existing pollux ↔ Tongsuo deployments keep
	// resuming without configuration. Deployments resuming against an
	// RFC 8446-conformant peer select ResumptionPSKRFC8446 to use
	// labelResumptionRFC8446 instead.
	labelResumption = "resumption"

	// labelResumptionRFC8446 is the RFC 8446 §7.1 label for the same step:
	//
	//	PSK = HKDF-Expand-Label(RMS, "res psk", ticket_nonce, Hash.length)
	//
	// Selected through ResumptionPSKRFC8446.
	labelResumptionRFC8446 = "res psk"

	// Traffic secret labels.
	labelClientEarlyTraffic = "c e traffic"
	labelClientHSTraffic    = "c hs traffic"
	labelServerHSTraffic    = "s hs traffic"
	labelClientAPTraffic    = "c ap traffic"
	labelServerAPTraffic    = "s ap traffic"

	// Exporter label.
	labelExporterMaster = "exp master"

	// Resumption master secret label.
	labelResumptionMaster = "res master"

	// Binder key labels (RFC 8446 §7.1).
	labelExternalBinder   = "ext binder"
	labelResumptionBinder = "res binder"

	// Key and IV derivation labels.
	labelKey = "key"
	labelIV  = "iv"

	// QUIC packet protection labels per RFC 9001 §5.1.
	// These replace the TLS "key"/"iv" labels when a traffic secret is used to
	// protect QUIC packets rather than TLS 1.3 records.
	labelQUICKey = "quic key"
	labelQUICIV  = "quic iv"
	labelQUICHP  = "quic hp"
	labelQUICKU  = "quic ku"

	// QUIC Initial secret derivation labels per RFC 9001 §5.2.
	labelQUICClientIn = "client in"
	labelQUICServerIn = "server in"
)
