// Package main — dudenest-relay CLI
// Commands: upload, download, info, bench
package main

import "path/filepath"

import (
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	gdriveconn "github.com/dudenest/dudenest-relay/internal/cloudconn/gdrive"
	"github.com/dudenest/dudenest-relay/internal/cloudconn/local"
	megaconn "github.com/dudenest/dudenest-relay/internal/cloudconn/mega"
	"github.com/dudenest/dudenest-relay/internal/crypto"
	"github.com/dudenest/dudenest-relay/internal/pipeline"
	"github.com/dudenest/dudenest-relay/pkg/types"
)

var (
	masterKey        string
	storePath        string
	cloudPath        string
	outputPath       string
	provider         string
	megaEmail        string
	megaPassword     string
	megaBasePath     string
	gdriveTokenPath  string
	gdriveSecretPath string
	gdriveBasePath   string
	uploadStrategy   string
)

func main() {
	root := &cobra.Command{
		Use:   "relay",
		Short: "dudenest-relay — encrypted block storage with erasure coding",
	}
	root.PersistentFlags().StringVar(&masterKey, "key", "", "master key hex (32 bytes) or password; prefer the RELAY_KEY env var, because arguments are visible in the process list")
	root.PersistentFlags().StringVar(&relayConfigPath, "config", "", "path to relay.json config file (default: ~/.config/dudenest/relay.json)")
	root.PersistentFlags().StringVar(&storePath, "map-store", "/tmp/dudenest-maps", "path for FileMap storage")
	root.PersistentFlags().StringVar(&provider, "provider", "auto", "cloud provider: auto, local, mega, gdrive")
	// local provider flags
	root.PersistentFlags().StringVar(&cloudPath, "cloud-path", "/tmp/dudenest-blocks", "local cloud provider path")
	// MEGA flags
	root.PersistentFlags().StringVar(&megaEmail, "mega-email", "", "MEGA.nz account email")
	root.PersistentFlags().StringVar(&megaPassword, "mega-password", "", "MEGA.nz account password")
	root.PersistentFlags().StringVar(&megaBasePath, "mega-path", "dudenest", "MEGA.nz base folder path (v0.10.0+ default; legacy 'dudenest-relay' folders are read-aliased — see PHOTOS-FILES-REDESIGN.md §1.2)")
	// GDrive flags
	root.PersistentFlags().StringVar(&gdriveTokenPath, "gdrive-token", "", "path to gdrive_<id>.json token file")
	root.PersistentFlags().StringVar(&gdriveSecretPath, "gdrive-secret", "/root/.config/dudenest/gdrive_client_secret.json", "path to client_secret.json")
	root.PersistentFlags().StringVar(&gdriveBasePath, "gdrive-path", "dudenest", "Google Drive base folder name (v0.10.0+ default; legacy 'dudenest-relay' folders are read-aliased — see PHOTOS-FILES-REDESIGN.md §1.2)")
	// uploadStrategy flag is now ignored — the only strategy is "1 file + N replicas". Kept for
	// backward CLI compatibility (existing operator scripts pass --strategy). v0.21.0+.
	root.PersistentFlags().StringVar(&uploadStrategy, "strategy", "Replica", "DEPRECATED: only Replica is supported")

	root.Version = Version
	authCmd := &cobra.Command{Use: "auth", Short: "Authenticate cloud provider accounts"}
	authCmd.AddCommand(authGDriveCmd())
	root.AddCommand(uploadCmd(), downloadCmd(), infoCmd(), benchCmd(), serveCmd(), serveAuthCmd(), authCmd, setupCmd(), recoverCmd(), versionCmd(), updateCmd())
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func getKey() ([]byte, error) {
	secret := masterKey
	if secret == "" {
		secret = os.Getenv("RELAY_KEY") // set by EnvironmentFile=relay.env in the systemd unit
	}
	if secret == "" {
		return nil, fmt.Errorf("master key missing: set RELAY_KEY or pass --key")
	}
	if len(secret) == 64 { // hex encoded 32 bytes
		return hex.DecodeString(secret)
	}
	key := crypto.DeriveKeyFromPassword(secret, "dudenest-relay-salt-v1")
	return key, nil
}

func getClouds() ([]types.CloudProvider, error) {
	// Use --config-dir if set (serve command), otherwise fallback to default
	configDir := authConfigDir
	if configDir == "" {
		home, _ := os.UserHomeDir()
		configDir = filepath.Join(home, ".config/dudenest")
	}
	// If provider is "auto", load all saved tokens
	if provider == "auto" || provider == "" {
		return pipeline.LoadAllProviders(configDir, gdriveSecretPath, gdriveBasePath)
	}

	switch provider {
	case "mega":
		if megaEmail == "" || megaPassword == "" {
			return nil, fmt.Errorf("--mega-email and --mega-password required for mega provider")
		}
		p, err := megaconn.New(megaEmail, megaPassword, megaBasePath)
		if err != nil {
			return nil, err
		}
		return []types.CloudProvider{p}, nil
	case "gdrive":
		if gdriveTokenPath == "" {
			return nil, fmt.Errorf("--gdrive-token required for gdrive provider")
		}
		p, err := gdriveconn.New("gdrive:manual", gdriveTokenPath, gdriveSecretPath, gdriveBasePath)
		if err != nil {
			return nil, err
		}
		return []types.CloudProvider{p}, nil
	default: // "local"
		return []types.CloudProvider{local.New(cloudPath)}, nil
	}
}

func getPipeline() (*pipeline.Pipeline, error) {
	key, err := getKey()
	if err != nil {
		return nil, err
	}
	clouds, err := getClouds()
	if err != nil {
		return nil, fmt.Errorf("cloud init: %w", err)
	}
	if len(clouds) == 0 {
		return nil, fmt.Errorf("no cloud providers available")
	}
	// CLI commands (upload/download/recover) use the legacy "first 2 in slice" path —
	// they're one-shot operations not meant to interact with the long-lived account.Manager
	// state owned by the running `relay serve`. Pass nil to opt into legacy uploadReplica path.
	return pipeline.New(key, clouds, storePath, nil)
}
func uploadCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "upload <file>",
		Short: "Upload a file (replicated to N cloud accounts per policy)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := getPipeline()
			if err != nil {
				return err
			}
			start := time.Now()
			fm, err := p.Upload(args[0])
			if err != nil {
				return fmt.Errorf("upload failed: %w", err)
			}
			elapsed := time.Since(start)
			fmt.Printf("✅ Uploaded: %s\n", fm.Name)
			fmt.Printf("   File ID:  %s\n", fm.FileID)
			fmt.Printf("   Size:     %d bytes (%.1f MB)\n", fm.Size, float64(fm.Size)/1024/1024)
			fmt.Printf("   Replicas: %d (1 file replicated to %d cloud accounts)\n", len(fm.Replicas), len(fm.Replicas))
			fmt.Printf("   SHA-256:  %s\n", fm.Hash)
			fmt.Printf("   Time:     %s (%.1f MB/s)\n", elapsed, float64(fm.Size)/elapsed.Seconds()/1024/1024)
			return nil
		},
	}
}

func downloadCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "download <file-id>",
		Short: "Download, decrypt and reassemble a file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := getPipeline()
			if err != nil {
				return err
			}
			if outputPath == "" {
				return fmt.Errorf("--output required")
			}
			start := time.Now()
			if err := p.Download(args[0], outputPath); err != nil {
				return fmt.Errorf("download failed: %w", err)
			}
			fmt.Printf("✅ Downloaded: %s (%.1fs)\n", outputPath, time.Since(start).Seconds())
			return nil
		},
	}
	cmd.Flags().StringVar(&outputPath, "output", "", "output file path")
	return cmd
}

func infoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "Show relay configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := getKey()
			if err != nil {
				return err
			}
			fmt.Printf("dudenest-relay v0.4.2\n")
			fmt.Printf("Master key: %s...\n", hex.EncodeToString(key[:4]))
			fmt.Printf("Provider:   %s\n", provider)
			if provider == "local" {
				fmt.Printf("Cloud path: %s\n", cloudPath)
			}
			fmt.Printf("Map store:  %s\n", storePath)
			fmt.Printf("Storage:    1 file + N replicas (per account.SelectReplicas policy)\n")
			return nil
		},
	}
}

func benchCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "bench <file>",
		Short: "Benchmark upload+download pipeline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := getPipeline()
			if err != nil {
				return err
			}
			fmt.Printf("Benchmarking %s ...\n", args[0])
			start := time.Now()
			fm, err := p.Upload(args[0])
			if err != nil {
				return err
			}
			uploadTime := time.Since(start)
			tmpOut := "/tmp/dudenest-bench-output"
			start = time.Now()
			if err := p.Download(fm.FileID, tmpOut); err != nil {
				return err
			}
			downloadTime := time.Since(start)
			os.Remove(tmpOut) //nolint:errcheck
			size := float64(fm.Size) / 1024 / 1024
			fmt.Printf("\n📊 Benchmark Results:\n")
			fmt.Printf("   File size:     %.1f MB\n", size)
			fmt.Printf("   Upload:        %s (%.1f MB/s)\n", uploadTime, size/uploadTime.Seconds())
			fmt.Printf("   Download:      %s (%.1f MB/s)\n", downloadTime, size/downloadTime.Seconds())
			fmt.Printf("   Replicas:      %d\n", len(fm.Replicas))
			return nil
		},
	}
}
