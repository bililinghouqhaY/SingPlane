package service

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
	"singplane/server/internal/db"
)

const (
	backupFormat    = "singplane-backup-v1"
	encryptedFormat = "singplane-backup-enc-v1"
	MaxBackupFile   = 10 << 20
	maxBackupJSON   = 16 << 20
)

var ErrBackup = errors.New("invalid backup")

func invalidBackup(message string) error { return fmt.Errorf("%w: %s", ErrBackup, message) }

type BackupStats struct {
	Users        int `json:"users"`
	Nodes        int `json:"nodes"`
	Endpoints    int `json:"endpoints"`
	Overrides    int `json:"mrs_overrides"`
	SubOverrides int `json:"sub_overrides"`
	Settings     int `json:"settings"`
}

type Backup struct {
	Format        string                    `json:"format"`
	Scope         string                    `json:"scope"`
	CreatedAt     int64                     `json:"created_at"`
	SHA256        string                    `json:"sha256,omitempty"`
	Settings      map[string]string         `json:"settings"`
	Nodes         []db.Record               `json:"nodes"`
	Endpoints     []db.Record               `json:"endpoints"`
	Users         []db.Record               `json:"users"`
	Overrides     map[string]backupOverride `json:"user_mrs_configs"`
	SubOverrides  map[string]backupOverride `json:"user_sub_configs,omitempty"`
	Releases      []db.Record               `json:"singbox_releases"`
	AgentReleases []db.Record               `json:"agent_releases,omitempty"`

	hasSubOverrides bool `json:"-"`
}

type backupJSON struct {
	Format        string                     `json:"format"`
	Scope         string                     `json:"scope"`
	CreatedAt     int64                      `json:"created_at"`
	SHA256        string                     `json:"sha256,omitempty"`
	Settings      map[string]string          `json:"settings"`
	Nodes         []db.Record                `json:"nodes"`
	Endpoints     []db.Record                `json:"endpoints"`
	Users         []db.Record                `json:"users"`
	Overrides     map[string]backupOverride  `json:"user_mrs_configs"`
	SubOverrides  *map[string]backupOverride `json:"user_sub_configs,omitempty"`
	Releases      []db.Record                `json:"singbox_releases"`
	AgentReleases []db.Record                `json:"agent_releases,omitempty"`
}

// MarshalJSON preserves the distinction between an omitted user_sub_configs section
// (nil map, e.g. legacy or MRS-only backups) and an explicit empty object ({}).
func (b Backup) MarshalJSON() ([]byte, error) {
	wire := backupJSON{
		Format:        b.Format,
		Scope:         b.Scope,
		CreatedAt:     b.CreatedAt,
		SHA256:        b.SHA256,
		Settings:      b.Settings,
		Nodes:         b.Nodes,
		Endpoints:     b.Endpoints,
		Users:         b.Users,
		Overrides:     b.Overrides,
		Releases:      b.Releases,
		AgentReleases: b.AgentReleases,
	}
	if b.SubOverrides != nil {
		m := b.SubOverrides
		wire.SubOverrides = &m
	}
	return json.Marshal(wire)
}

type backupOverride struct {
	Enabled   int    `json:"enabled"`
	Mode      string `json:"mode"`
	Prefix    string `json:"node_prefix"`
	Config    string `json:"config_json"`
	UpdatedAt int64  `json:"updated_at"`
}

func (b Backup) Stats() BackupStats {
	return BackupStats{
		Users:        len(b.Users),
		Nodes:        len(b.Nodes),
		Endpoints:    len(b.Endpoints),
		Overrides:    len(b.Overrides),
		SubOverrides: len(b.SubOverrides),
		Settings:     len(b.Settings),
	}
}

// Hash the canonical JSON with the checksum field omitted. Map keys are
// ordered by encoding/json, and capture orders each table by primary key.
func (b Backup) checksum() (string, error) {
	b.SHA256 = ""
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (b *Backup) compress() ([]byte, error) {
	sum, err := b.checksum()
	if err != nil {
		return nil, err
	}
	b.SHA256 = sum
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBackupJSON {
		return nil, invalidBackup("backup exceeds 16 MiB uncompressed")
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err = z.Write(raw); err != nil {
		return nil, err
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type encryptedBackup struct {
	Format     string `json:"format"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func (e encryptedBackup) aead(pass string) (cipher.AEAD, error) {
	key, err := scrypt.Key([]byte(pass), e.Salt, 32768, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func EncryptBackup(gz []byte, pass string) ([]byte, error) {
	if utf8.RuneCountInString(pass) < 8 {
		return nil, invalidBackup("passphrase must contain at least 8 characters")
	}
	e := encryptedBackup{Format: encryptedFormat, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	rand.Read(e.Salt)
	rand.Read(e.Nonce)
	a, err := e.aead(pass)
	if err != nil {
		return nil, err
	}
	e.Ciphertext = a.Seal(nil, e.Nonce, gz, []byte(e.Format))
	return json.Marshal(e)
}

func strictBackupJSON(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return invalidBackup("invalid JSON or unexpected field")
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return invalidBackup("expected one JSON value")
	}
	return nil
}

func unpackBackup(raw []byte) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, invalidBackup("invalid gzip header")
	}
	defer z.Close()
	data, err := io.ReadAll(io.LimitReader(z, maxBackupJSON+1))
	if err != nil {
		return nil, invalidBackup("corrupt gzip data")
	}
	if len(data) > maxBackupJSON {
		return nil, invalidBackup("backup exceeds 16 MiB uncompressed")
	}
	return data, nil
}

type BackupInspection struct {
	Valid           bool         `json:"valid"`
	Encrypted       bool         `json:"encrypted"`
	NeedsPassphrase bool         `json:"needs_passphrase,omitempty"`
	Scope           string       `json:"scope,omitempty"`
	Format          string       `json:"format_version,omitempty"`
	CreatedAt       int64        `json:"created_at,omitempty"`
	SHA256          string       `json:"sha256,omitempty"`
	Stats           *BackupStats `json:"stats,omitempty"`
	Warnings        []string     `json:"warnings"`
}

func DecodeBackup(ctx context.Context, raw []byte, pass string) (*Backup, BackupInspection, error) {
	info := BackupInspection{Warnings: []string{}}
	var err error
	if !bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		var header struct{ Format string }
		if err := json.Unmarshal(raw, &header); err != nil {
			return nil, info, invalidBackup("unrecognized backup file")
		}
		if header.Format == encryptedFormat {
			info.Encrypted = true
			var e encryptedBackup
			if err := strictBackupJSON(raw, &e); err != nil {
				return nil, info, err
			}
			if len(e.Salt) != 16 || len(e.Nonce) != 12 || len(e.Ciphertext) < 16 {
				return nil, info, invalidBackup("invalid encrypted envelope")
			}
			if pass == "" {
				info.NeedsPassphrase = true
				info.Warnings = []string{"该备份文件已加密，请输入解密口令"}
				return nil, info, nil
			}
			a, err := e.aead(pass)
			if err != nil {
				return nil, info, err
			}
			raw, err = a.Open(nil, e.Nonce, e.Ciphertext, []byte(e.Format))
			if err != nil {
				return nil, info, invalidBackup("incorrect passphrase or damaged ciphertext")
			}
		}
	}
	if info.Encrypted || bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		raw, err = unpackBackup(raw)
		if err != nil {
			return nil, info, err
		}
	}
	if len(raw) > maxBackupJSON {
		return nil, info, invalidBackup("backup exceeds 16 MiB")
	}
	var b Backup
	if err := strictBackupJSON(raw, &b); err != nil {
		return nil, info, err
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawFields); err != nil {
		return nil, info, invalidBackup("invalid JSON or unexpected field")
	}
	if rawSub, ok := rawFields["user_sub_configs"]; ok && !bytes.Equal(bytes.TrimSpace(rawSub), []byte("null")) {
		b.hasSubOverrides = true
	}
	if b.Format != backupFormat || (b.Scope != "full" && b.Scope != "mrs" && b.Scope != "sub") || b.CreatedAt <= 0 ||
		b.Nodes == nil || b.Endpoints == nil || b.Users == nil || b.Settings == nil || b.Overrides == nil || b.Releases == nil {
		return nil, info, invalidBackup("incomplete or unsupported backup")
	}
	sum, err := b.checksum()
	if err != nil {
		return nil, info, err
	}
	if sum != b.SHA256 {
		return nil, info, invalidBackup("checksum mismatch")
	}
	if err = b.validate(ctx); err != nil {
		return nil, info, err
	}
	if b.Scope == "full" && !b.hasSubOverrides {
		info.Warnings = append(info.Warnings, "Backup omits user_sub_configs; existing standard subscription overrides will be preserved on restore")
	}
	stats := b.Stats()
	info.Valid, info.Scope, info.Format, info.CreatedAt, info.SHA256, info.Stats = true, b.Scope, b.Format, b.CreatedAt, sum, &stats
	return &b, info, nil
}

func (b *Backup) validate(ctx context.Context) error {
	if b.Scope == "mrs" {
		if len(b.Nodes)+len(b.Endpoints)+len(b.Users)+len(b.Releases)+len(b.AgentReleases) > 0 {
			return invalidBackup("unexpected full-scope data")
		}
		if len(b.SubOverrides) > 0 {
			return invalidBackup("unexpected standard subscription overrides in MRS backup")
		}
		for key := range b.Settings {
			if !mrsBackupKey(key) {
				return invalidBackup("unexpected MRS setting")
			}
		}
	}
	if b.Scope == "sub" {
		if len(b.Nodes)+len(b.Endpoints)+len(b.Users)+len(b.Releases)+len(b.AgentReleases) > 0 {
			return invalidBackup("unexpected full-scope data")
		}
		if len(b.Overrides) > 0 {
			return invalidBackup("unexpected MRS overrides in standard subscription backup")
		}
		for key := range b.Settings {
			if !subBackupKey(key) {
				return invalidBackup("unexpected standard subscription setting")
			}
		}
	}
	if raw, ok := b.Settings["clash_template_yaml"]; ok {
		if _, err := ParseClashTemplate(raw); err != nil {
			return invalidBackup("invalid Clash template")
		}
	}
	for k, v := range b.Settings {
		if err := ValidateMRSSetting(k, v); err != nil {
			return invalidBackup(err.Error())
		}
	}
	for _, key := range []string{"mrs_global_updated_at", "sub_global_updated_at"} {
		if stamp, found := b.Settings[key]; found {
			if _, err := strconv.ParseInt(stamp, 10, 64); err != nil {
				return invalidBackup("invalid " + key)
			}
		}
	}
	for _, key := range []string{"mrs_global_config", "sub_global_config"} {
		if raw := b.Settings[key]; raw != "" {
			var global *MRSConfig
			if err := strictBackupJSON([]byte(raw), &global); err != nil || global == nil {
				return invalidBackup("invalid global subscription configuration")
			}
			if err := (MRSPreviewRequest{GlobalConfig: global}).validateDrafts(); err != nil {
				return invalidBackup(err.Error())
			}
		}
	}
	for _, overrides := range []map[string]backupOverride{b.Overrides, b.SubOverrides} {
		for uid, v := range overrides {
			if uid == "" || (v.Enabled != 0 && v.Enabled != 1) || (v.Mode != "inherit" && v.Mode != "custom") {
				return invalidBackup("invalid user subscription configuration")
			}
			var o *UserMRSOverride
			if err := strictBackupJSON([]byte(v.Config), &o); err != nil || o == nil || (v.Mode == "custom" && o.CustomConfig == nil) {
				return invalidBackup("invalid subscription override")
			}
			if err := (MRSPreviewRequest{UserOverride: o}).validateDrafts(); err != nil {
				return invalidBackup(err.Error())
			}
		}
	}
	if b.Scope == "mrs" || b.Scope == "sub" {
		return nil
	}
	if _, err := strconv.ParseInt(b.Settings["_last_maintenance"], 10, 64); err != nil {
		return invalidBackup("invalid maintenance timestamp")
	}
	if b.Settings["_member_descriptor_key"] == "" {
		return invalidBackup("missing member descriptor key")
	}
	var legacy map[string]legacyUser
	if err := json.Unmarshal([]byte(b.Settings["legacy_tier_tokens"]), &legacy); err != nil || legacy == nil {
		return invalidBackup("invalid legacy subscription tokens")
	}
	return b.validateFull(ctx)
}
