// Package packaging embeds the systemd units that `leurre install` writes.
package packaging

import "embed"

// Units holds systemd/leurre*.service.
//
//go:embed systemd/*.service
var Units embed.FS

// System holds the files of hardened mode: system/leurre* and sysusers.conf.
//
//go:embed system/*
var System embed.FS
