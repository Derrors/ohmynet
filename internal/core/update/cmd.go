package update

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

type updateCmdFactory struct {
	resolveRootDir func(cmd *cobra.Command) string
	newUpdater     func(dataDir, binPath, envFile, healthURL string) (*Updater, error)
	binPath        string
	envFile        string
	healthURL      string
}

func (f *updateCmdFactory) effectiveDataDir(cmd *cobra.Command) string {
	if f.resolveRootDir != nil {
		if d := f.resolveRootDir(cmd); d != "" {
			return d
		}
	}
	return DefaultDataDir
}

func (f *updateCmdFactory) buildUpdater(cmd *cobra.Command) (*Updater, error) {
	return f.newUpdater(f.effectiveDataDir(cmd), f.binPath, f.envFile, f.healthURL)
}

// NewCommand 创建 `ohmynet update` 根命令及 check / apply / status / run 四个子命令。
func NewCommand(resolveRootDir func(cmd *cobra.Command) string) *cobra.Command {
	return newCommand(resolveRootDir, NewDefaultUpdater)
}

func newCommand(
	resolveRootDir func(cmd *cobra.Command) string,
	newUpdater func(dataDir, binPath, envFile, healthURL string) (*Updater, error),
) *cobra.Command {
	if newUpdater == nil {
		newUpdater = NewDefaultUpdater
	}
	factory := &updateCmdFactory{
		resolveRootDir: resolveRootDir,
		newUpdater:     newUpdater,
	}

	root := &cobra.Command{
		Use:          "update",
		Short:        "Signed self-update commands (root only, native systemd deployment)",
		SilenceUsage: true,
	}
	root.PersistentFlags().StringVar(&factory.binPath, "bin", DefaultBinPath, "installed ohmynet binary path")
	root.PersistentFlags().StringVar(&factory.envFile, "env-file", DefaultEnvFile, "systemd environment file path")
	root.PersistentFlags().StringVar(&factory.healthURL, "health-url", "", "override local /api/health URL (defaults to OHMYNET_LISTEN)")

	root.AddCommand(
		newCheckCmd(factory),
		newApplyCmd(factory),
		newStatusCmd(factory),
		newRunCmd(factory),
	)
	root.SetOut(os.Stdout)
	return root
}

func newCheckCmd(factory *updateCmdFactory) *cobra.Command {
	var checkFromDir string
	cmd := &cobra.Command{
		Use:          "check",
		Short:        "Fetch and verify the latest signed release manifest and write update-status.json",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			u, err := factory.buildUpdater(cmd)
			if err != nil {
				return err
			}
			st, err := u.Check(cmd.Context(), CheckOptions{FromDir: checkFromDir})
			if err != nil {
				return err
			}
			if st.Note != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "current=%s latest=%s (%s)\n", st.CurrentVersion, st.LatestVersion, st.Note)
			} else if st.UpdateAvailable {
				fmt.Fprintf(cmd.OutOrStdout(), "update available: %s -> %s (run: sudo ohmynet update apply)\n", st.CurrentVersion, st.LatestVersion)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "up to date: %s (latest: %s)\n", st.CurrentVersion, st.LatestVersion)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&checkFromDir, "from-dir", "", "read signed manifest from local directory instead of GitHub")
	return cmd
}

func newApplyCmd(factory *updateCmdFactory) *cobra.Command {
	var (
		applyVersion         string
		applyFromDir         string
		applyAllowDowngrade  bool
		applyRestoreSnapshot string
		applyNoStart         bool
	)
	cmd := &cobra.Command{
		Use:          "apply",
		Short:        "Verify, snapshot, atomically replace binary, and health-check (rolls back automatically on failure)",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			u, err := factory.buildUpdater(cmd)
			if err != nil {
				return err
			}
			res, err := u.Apply(cmd.Context(), ApplyOptions{
				Version:         applyVersion,
				FromDir:         applyFromDir,
				AllowDowngrade:  applyAllowDowngrade,
				RestoreSnapshot: applyRestoreSnapshot,
				NoStart:         applyNoStart,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "updated ohmynet %s -> %s (snapshot: %s)\n", res.FromVersion, res.ToVersion, res.SnapshotID)
			return nil
		},
	}
	cmd.Flags().StringVar(&applyVersion, "version", "", "target signed release version (e.g. v0.2.0)")
	cmd.Flags().StringVar(&applyFromDir, "from-dir", "", "install from local signed release directory")
	cmd.Flags().BoolVar(&applyAllowDowngrade, "allow-downgrade", false, "explicitly allow downgrading to an older version")
	cmd.Flags().StringVar(&applyRestoreSnapshot, "restore-snapshot", "", "snapshot ID to restore when downgrading across DB schemas")
	cmd.Flags().BoolVar(&applyNoStart, "no-start", false, "do not restart service or run health check after replacing binary")
	return cmd
}

func newStatusCmd(factory *updateCmdFactory) *cobra.Command {
	var statusJSON bool
	cmd := &cobra.Command{
		Use:          "status",
		Short:        "Show current version, deployment mode, update policy, and last check/apply status",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			u, err := factory.buildUpdater(cmd)
			if err != nil {
				return err
			}
			s, err := u.Status()
			if err != nil {
				return err
			}
			if statusJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(s)
			}
			writeStatusSummaryText(cmd.OutOrStdout(), s)
			return nil
		},
	}
	cmd.Flags().BoolVar(&statusJSON, "json", false, "output status as JSON")
	return cmd
}

func writeStatusSummaryText(out io.Writer, s *StatusSummary) {
	fmt.Fprintf(out, "Current version : %s (commit %s)\n", s.CurrentVersion, s.Commit)
	fmt.Fprintf(out, "Deployment      : %s\n", s.Deployment)
	fmt.Fprintf(out, "Update policy   : %s\n", s.UpdatePolicy)
	if s.CheckedAt != "" {
		fmt.Fprintf(out, "Last checked    : %s\n", s.CheckedAt)
	}
	if s.LatestVersion != "" {
		fmt.Fprintf(out, "Latest version  : %s (update_available=%v)\n", s.LatestVersion, s.UpdateAvailable)
	}
	if s.Note != "" {
		fmt.Fprintf(out, "Note            : %s\n", s.Note)
	}
	if s.CheckError != "" {
		fmt.Fprintf(out, "Last check error: %s\n", s.CheckError)
	}
	if s.LastApplyAt != "" {
		fmt.Fprintf(out, "Last apply      : %s (%s -> %s, result=%s)\n",
			s.LastApplyAt, s.LastApplyFrom, s.LastApplyTo, s.LastApplyResult)
	}
	if s.LastApplyError != "" {
		fmt.Fprintf(out, "Last apply error: %s\n", s.LastApplyError)
	}
}

func newRunCmd(factory *updateCmdFactory) *cobra.Command {
	return &cobra.Command{
		Use:          "run",
		Short:        "Execute scheduled update policy (off / check / auto) for ohmynet-update.timer",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			u, err := factory.buildUpdater(cmd)
			if err != nil {
				return err
			}
			policy := ReadUpdatePolicy(factory.envFile)
			if policy == PolicyOff {
				fmt.Fprintln(cmd.OutOrStdout(), "update policy is 'off'; skipping")
				return nil
			}
			st, err := u.Run(cmd.Context())
			if err != nil {
				return err
			}
			if st != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "policy=%s current=%s latest=%s update_available=%v\n",
					policy, st.CurrentVersion, st.LatestVersion, st.UpdateAvailable)
			}
			return nil
		},
	}
}
