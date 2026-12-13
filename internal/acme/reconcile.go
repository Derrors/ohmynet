package acme

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/reconcile"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var _ reconcile.Module = (*Service)(nil)

// Name 实现 reconcile.Module。
func (s *Service) Name() string {
	return ModuleName
}

// -----------------------------------------------------------------------------
// Reconciler Plan / Preview / Apply（签发与续签）
// -----------------------------------------------------------------------------

// Plan 实现 reconcile.Module：为指定证书 ID 构建签发/续签 Plan（Reversible=false，绝不含私钥）。
func (s *Service) Plan(ctx context.Context, desired any) (*reconcile.Plan, error) {
	certID, ok := desired.(string)
	if !ok || strings.TrimSpace(certID) == "" {
		return nil, fmt.Errorf("%w: acme Plan expects certificate ID string", ErrInvalidInput)
	}
	pending, err := s.buildIssuePlan(ctx, strings.TrimSpace(certID))
	if err != nil {
		return nil, err
	}
	s.storePendingPlan(pending)
	return pending.plan, nil
}

// PreviewIssue 为指定证书生成签发/续签 Plan 预览（只读，不触碰远端 DNS 或 CA）。
func (s *Service) PreviewIssue(ctx context.Context, certID string) (*IssuePreviewResponse, error) {
	pending, err := s.buildIssuePlan(ctx, strings.TrimSpace(certID))
	if err != nil {
		return nil, err
	}
	s.storePendingPlan(pending)
	return pending.preview, nil
}

// ApplyIssue 执行已预览的证书签发 Plan；M11：必须携带非空且有效的 plan_id，禁止跳过预览直接签发。
func (s *Service) ApplyIssue(ctx context.Context, actor, _ /*ip*/, certID, planID string) (*reconcile.Result, error) {
	if strings.TrimSpace(planID) == "" {
		return nil, fmt.Errorf("%w: plan_id is required; preview issuance first", ErrInvalidInput)
	}
	p, err := s.consumePendingPlan(planID, certID)
	if err != nil {
		return nil, err
	}
	return s.reconciler.Execute(ctx, actor, p.plan)
}

// RenewNow 立即续签指定证书（无需事先预览，仅供 /renew 接口使用；M11）。
func (s *Service) RenewNow(ctx context.Context, actor, _ /*ip*/, certID string) (*reconcile.Result, error) {
	p, err := s.buildIssuePlan(ctx, strings.TrimSpace(certID))
	if err != nil {
		return nil, err
	}
	return s.reconciler.Execute(ctx, actor, p.plan)
}

func (s *Service) buildIssuePlan(ctx context.Context, certID string) (*pendingIssuePlan, error) {
	rec, err := s.findCertRecord(certID)
	if err != nil {
		return nil, err
	}
	acc, err := s.findAccountRecord(rec.GetString("account"))
	if err != nil {
		return nil, fmt.Errorf("%w: certificate account missing: %v", ErrInvalidInput, err)
	}
	dnsProv, err := s.findAndCheckDNSProvider(ctx, rec.GetString("dns_provider"))
	if err != nil {
		return nil, err
	}

	domains := decodeDomains(rec.GetString("domains"))
	if len(domains) == 0 {
		return nil, fmt.Errorf("%w: certificate has no valid domains", ErrInvalidInput)
	}
	challenges := ChallengeRecordsForDomains(domains)

	var warnings []WarningItem
	if acc.GetString("ca") == CALetsEncrypt {
		warnings = append(warnings, WarningItem{Code: WarnLEProductionRateLimit})
	}
	exportDir := strings.TrimSpace(rec.GetString("export_dir"))
	if exportDir != "" && s.exportRoot == "" {
		warnings = append(warnings, WarningItem{
			Code: WarnExportRootNotSet,
			Params: map[string]any{
				"export_dir": exportDir,
				"env_var":    EnvCertExportRoot,
			},
		})
	}

	op := reconcile.OpCreate
	if rec.GetString("cert_pem") != "" {
		op = reconcile.OpUpdate
	}
	planID := fmt.Sprintf("acme-%s-%s", rec.Id, core.GenerateDefaultRandomId())
	target := fmt.Sprintf("acme:%s:%s", rec.Id, domains[0])
	change := reconcile.Change{
		Module:     ModuleName,
		Target:     target,
		Op:         op,
		Reversible: false,
		Before: map[string]any{
			"status":     rec.GetString("status"),
			"not_after":  rec.GetString("not_after"),
			"fail_count": rec.GetInt("fail_count"),
		},
		After: map[string]any{
			"certificate_id":    rec.Id,
			"domains":           domains,
			"ca":                acc.GetString("ca"),
			"directory_url":     acc.GetString("directory_url"),
			"dns_provider_id":   dnsProv.ID,
			"dns_provider_name": dnsProv.Name,
			"dns_provider_type": dnsProv.Type,
			"challenge_records": challenges,
			"key_type":          rec.GetString("key_type"),
			"deploy_ingress":    rec.GetBool("deploy_ingress"),
			"export_dir":        exportDir,
		},
	}

	plan := &reconcile.Plan{
		ID:      planID,
		Source:  ModuleName,
		Changes: []reconcile.Change{change},
		Warns:   FormatPlanWarns(warnings),
	}

	expiresAt := s.now().UTC().Add(s.planTTL)
	preview := &IssuePreviewResponse{
		PlanID:           planID,
		ExpiresAt:        expiresAt.Format(time.RFC3339),
		CertificateID:    rec.Id,
		Domains:          domains,
		CA:               acc.GetString("ca"),
		DirectoryURL:     acc.GetString("directory_url"),
		DNSProviderID:    dnsProv.ID,
		DNSProviderName:  dnsProv.Name,
		DNSProviderType:  dnsProv.Type,
		ChallengeRecords: challenges,
		DeployIngress:    rec.GetBool("deploy_ingress"),
		ExportDir:        exportDir,
		Warnings:         warnings,
		Plan:             plan,
	}
	return &pendingIssuePlan{
		id:        planID,
		certID:    rec.Id,
		expiresAt: expiresAt,
		plan:      plan,
		preview:   preview,
	}, nil
}

// ApplyChange 实现 reconcile.Module：执行真正的 DNS-01 签发、落库、热更新 ingress 与文件导出；
// 同时支持外部所有者（owned_by 非空，如 Exposure 聚合 Plan）的幂等创建签发与删除。
// M9：使用两级证书锁（issueLock 串行化签发，recordLock 保护短事务读改写）并在写入前重新读取最新记录，
// 防止覆盖签发期间并发发生的 export_dir/deploy_ingress 修改，或在证书已被删除时产生孤儿私钥；
// 若由 system:scheduler 发起，在锁内重检续签资格避免重复签发。
func (s *Service) ApplyChange(ctx context.Context, change reconcile.Change) error {
	if change.Op == reconcile.OpNoop {
		return nil
	}
	if handled, err := s.applyOwnedChangeIfApplicable(ctx, change); handled {
		return err
	}

	afterMap, ok := change.After.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: unexpected acme change payload", ErrInvalidInput)
	}
	certID, _ := afterMap["certificate_id"].(string)
	if certID == "" {
		return fmt.Errorf("%w: missing certificate_id in acme change", ErrInvalidInput)
	}
	return s.issueCertByID(ctx, certID)
}

// RevertChange 实现 reconcile.Module：
// - 对于外部所有者（Exposure）新建并签发的 owned 证书（Reversible=true），回滚时删除该 owned 证书及私钥并重载 ingress（M3d §4.3）；
// - 手动证书签发或删除不可自动回滚，返回明确错误。
func (s *Service) RevertChange(ctx context.Context, change reconcile.Change) error {
	if handled, err := s.revertOwnedChangeIfApplicable(ctx, change); handled {
		return err
	}
	return fmt.Errorf("ACME certificate issuance (%s) is irreversible and cannot be rolled back automatically", change.Target)
}
