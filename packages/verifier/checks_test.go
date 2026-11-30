package verifier

// Each check named in spec/vectors, run through this verifier's public calls.
func init() {
	register("identity.parse", func(in input) (map[string]any, error) {
		id, err := ParseIdentityEvent(in.str("raw"))
		return map[string]any{"id": id}, err
	})
	register("identity.read", func(in input) (map[string]any, error) {
		id, err := ReadIdentity(in.str("identity"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id.ID, "key": id.Key().String(), "recoveries": id.Recoveries()}, nil
	})
	register("identity.check_backup", func(in input) (map[string]any, error) {
		id, err := ReadIdentity(in.str("identity"))
		if err != nil {
			return nil, err
		}
		backup, err := parsePoint(in.str("backup_key"))
		if err != nil {
			return nil, err
		}
		return map[string]any{}, CheckBackup(id, backup)
	})
	register("identity.newest", func(in input) (map[string]any, error) {
		pinned, err := ReadIdentity(in.str("pinned"))
		if err != nil {
			return nil, err
		}
		claimed, err := ReadIdentity(in.str("claimed"))
		if err != nil {
			return nil, err
		}
		newest, err := Newest(pinned, claimed)
		if err != nil {
			return nil, err
		}
		return map[string]any{"key": newest.Key().String()}, nil
	})
	register("identity.keys", func(in input) (map[string]any, error) {
		id, err := ReadIdentity(in.str("identity"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id.ID, "keys": points(id.Counting), "recoveries": id.Recoveries(), "statements": len(id.steps)}, nil
	})
	register("identity.newest_keys", func(in input) (map[string]any, error) {
		ids, err := identities(in, "pinned", "claimed")
		if err != nil {
			return nil, err
		}
		newest, err := Newest(ids[0], ids[1])
		if err != nil {
			return nil, err
		}
		return map[string]any{"keys": points(newest.Counting)}, nil
	})
	register("envelope.verify", func(in input) (map[string]any, error) {
		sender, err := ReadIdentity(in.str("sender_identity"))
		if err != nil {
			return nil, err
		}
		e, err := VerifyEnvelope(in.str("compact"), sender, in.num("now"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": e.ID(), "sender": e.Sender, "recipient": e.Recipient, "body": e.Body,
			"created_at": e.CreatedAt, "expires_at": e.ExpiresAt}, nil
	})
	register("address.parse", func(in input) (map[string]any, error) {
		name, domain, err := ParseAddress(in.str("address"))
		return map[string]any{"name": name, "domain": domain}, err
	})
	register("recovery_code.backup", func(in input) (map[string]any, error) {
		backup, err := RecoveryBackup(in.str("code"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "backup": backup.String(), "commitment": hashHex(backup)}, nil
	})
}

// points spells each key as the vectors do.
func points(keys []Point) []any {
	out := []any{}
	for _, k := range keys {
		out = append(out, k.String())
	}
	return out
}

func identities(in input, names ...string) ([]Identity, error) {
	out := []Identity{}
	for _, n := range names {
		id, err := ReadIdentity(in.str(n))
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}
