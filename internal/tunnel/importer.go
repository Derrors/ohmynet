// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/importer/normalize.go
//   - internal/application/importer/service.go
package tunnel

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type importSecretTxn struct {
	svc        *Service
	ctx        context.Context
	actor      string
	ip         string
	serverName string
	res        *ImportConfirmResult
	createdIDs []string
}

func (t *importSecretTxn) create(nameHint, value string) (string, error) {
	val := strings.TrimSpace(value)
	if val == "" || val == frpengine.RedactedValue {
		return "", nil
	}
	secName, err := t.svc.allocateUniqueSecretName(t.ctx, nameHint)
	if err != nil {
		return "", err
	}
	meta, err := t.svc.secrets.Create(t.ctx, t.actor, t.ip, secret.CreateInput{
		Name:        secName,
		Kind:        secret.KindFRP,
		Value:       val,
		Description: fmt.Sprintf("imported from podux (%s)", t.serverName),
	})
	if err != nil {
		return "", err
	}
	t.createdIDs = append(t.createdIDs, meta.ID)
	t.res.SecretsCreated++
	return meta.ID, nil
}

func (t *importSecretTxn) rollback() {
	for _, id := range t.createdIDs {
		if delErr := t.svc.secrets.Delete(t.ctx, t.actor, t.ip, id); delErr != nil {
			t.svc.logger.Warn("rollback imported frp secret failed", "secret_id", id, "error", delErr)
		}
	}
}

type plannedImportProxy struct {
	item      parsedImportProxy
	finalName string
	action    string // created | renamed | skipped | rejected
	validated ProxyInput
}

type plannedImportVisitor struct {
	item      parsedImportVisitor
	finalName string
	action    string // created | renamed | skipped | rejected
	validated VisitorInput
}

// PreviewPoduxImport 解析上传的 .toml 或 .zip（<=1MB），返回完整导入预览（不写库、不回显任何凭据明文）。
func (s *Service) PreviewPoduxImport(_ context.Context, raw []byte, filename string) (*ImportPreviewResponse, error) {
	bundle, err := parseImportPayload(raw, filename)
	if err != nil {
		return nil, err
	}
	return s.buildImportPreview(bundle), nil
}

// ConfirmPoduxImport 解析并按 conflict_mode（仅 skip | rename，绝不覆盖）执行导入：
// 所有凭据写入密钥库（kind=frp），含不支持字段的对象自动设为禁用并记录原因，创建的新启用服务器立即触发解析与 TUN 排除同步。
func (s *Service) ConfirmPoduxImport(ctx context.Context, actor, ip string, raw []byte, filename string, opts ImportConfirmOptions) (*ImportConfirmResult, error) {
	mode := opts.ConflictMode
	if mode == "" {
		mode = ConflictSkip
	}
	if mode != ConflictSkip && mode != ConflictRename {
		return nil, fmt.Errorf("%w: conflict_mode must be \"skip\" or \"rename\" (overwrite is forbidden)", ErrInvalidInput)
	}

	bundle, err := parseImportPayload(raw, filename)
	if err != nil {
		return nil, err
	}
	if override := strings.TrimSpace(opts.ServerNameOverride); override != "" {
		bundle.server.name = override
	}
	if err := checkImportedServerNotRejected(bundle.server); err != nil {
		return nil, err
	}

	res := &ImportConfirmResult{
		Warnings: bundle.warnings,
	}
	secTxn := &importSecretTxn{
		svc:        s,
		ctx:        ctx,
		actor:      actor,
		ip:         ip,
		serverName: bundle.server.name,
		res:        res,
	}

	// 1. 决定目标服务器（仅名称且地址端口全部相同时才匹配复用；仅名称相同但地址端口不同视为冲突）
	targetServerID, targetServerName, err := s.resolveImportTargetServer(bundle.server, mode, res)
	if err != nil {
		return nil, err
	}

	validatedServerInput, srvEnabled, err := s.prepareImportedServerForCommit(ctx, targetServerID, targetServerName, bundle.server, secTxn)
	if err != nil {
		secTxn.rollback()
		return nil, err
	}

	plannedProxies, err := s.planImportedProxies(ctx, targetServerID, targetServerName, bundle.proxies, mode, secTxn, res)
	if err != nil {
		secTxn.rollback()
		return nil, err
	}

	plannedVisitors, visitorNameRemap, err := s.planImportedVisitors(ctx, targetServerID, targetServerName, bundle.visitors, mode, secTxn, res)
	if err != nil {
		secTxn.rollback()
		return nil, err
	}

	// 2. 在单事务中原子写入 server、proxies、visitors 并回填 visitor fallback_to（全部以待发布状态写入，不直接生效）。
	if err := s.commitImportBundleLocked(
		targetServerID, targetServerName, bundle, opts, srvEnabled, validatedServerInput,
		plannedProxies, plannedVisitors, visitorNameRemap, res,
	); err != nil {
		secTxn.rollback()
		return nil, err
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.import.confirm",
		Target: res.ServerID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"format":            bundle.format,
			"conflict_mode":     string(mode),
			"server_action":     res.ServerAction,
			"server_name":       res.ServerName,
			"proxies_created":   res.ProxiesCreated,
			"proxies_renamed":   res.ProxiesRenamed,
			"proxies_skipped":   res.ProxiesSkipped,
			"proxies_disabled":  res.ProxiesDisabled,
			"visitors_created":  res.VisitorsCreated,
			"visitors_renamed":  res.VisitorsRenamed,
			"visitors_skipped":  res.VisitorsSkipped,
			"visitors_disabled": res.VisitorsDisabled,
			"secrets_created":   res.SecretsCreated,
		},
		IP: ip,
	})

	return res, nil
}

func checkImportedServerNotRejected(srv parsedImportServer) error {
	// 若服务器本身未通过明文凭据或证书校验，禁止导入（绝不静默丢弃、绝不明文入库、绝不回显凭据值）
	if !srv.willReject {
		return nil
	}
	joined := strings.Join(srv.rejectReasons, "; ")
	sentinel := ErrInvalidInput
	if strings.Contains(strings.ToLower(joined), "plaintext") || strings.Contains(strings.ToLower(joined), "private key") {
		sentinel = ErrPlaintextSecret
	}
	return fmt.Errorf("%w: server %q cannot be imported: %s", sentinel, srv.name, joined)
}

func (s *Service) resolveImportTargetServer(srv parsedImportServer, mode ImportConflictMode, res *ImportConfirmResult) (targetServerID, targetServerName string, err error) {
	exactSrv, nameConflictSrv := s.findExistingServerForImport(srv.name, srv.serverAddr, srv.serverPort)
	targetServerName = srv.name

	if exactSrv != nil {
		switch mode {
		case ConflictSkip:
			if exactSrv.GetBool("pending_delete") {
				return "", "", fmt.Errorf("%w: target server %q is pending deletion", ErrConflict, exactSrv.GetString("name"))
			}
			targetServerID = exactSrv.Id
			targetServerName = exactSrv.GetString("name")
			res.ServerID = targetServerID
			res.ServerName = targetServerName
			res.ServerAction = "skipped"
		case ConflictRename:
			targetServerName = s.allocateUniqueServerName(srv.name)
			res.ServerAction = "renamed"
		}
		return targetServerID, targetServerName, nil
	}

	if nameConflictSrv != nil || s.isServerNamePublishing(srv.name) {
		switch mode {
		case ConflictSkip:
			if s.isServerNamePublishing(srv.name) {
				return "", "", fmt.Errorf("%w: server name %q is reserved by an active publish", ErrConflict, srv.name)
			}
			return "", "", fmt.Errorf("%w: server name %q already exists with a different address/port; use rename mode or choose another server_name_override", ErrConflict, srv.name)
		case ConflictRename:
			targetServerName = s.allocateUniqueServerName(srv.name)
			res.ServerAction = "renamed"
		}
		return "", targetServerName, nil
	}

	res.ServerAction = "created"
	return "", targetServerName, nil
}

func (s *Service) prepareImportedServerForCommit(
	ctx context.Context,
	targetServerID, targetServerName string,
	srv parsedImportServer,
	secTxn *importSecretTxn,
) (ServerInput, bool, error) {
	srvEnabled := !srv.willDisable
	if targetServerID != "" {
		return ServerInput{}, srvEnabled, nil
	}

	// 新建服务器前，先用与 API 相同的 validateServerInput 校验（不含尚未创建的密钥 ID）
	preSrvIn := ServerInput{
		Name:                  targetServerName,
		ServerAddr:            srv.serverAddr,
		ServerPort:            srv.serverPort,
		User:                  srv.user,
		AuthMethod:            srv.authMethod,
		AuthConfig:            srv.authConfig,
		Transport:             srv.transport,
		LogConfig:             srv.logConfig,
		Metadatas:             srv.metadatas,
		TLSClientCert:         srv.tlsClientCert,
		TLSTrustedCA:          srv.tlsTrustedCA,
		TLSInsecureSkipVerify: false, // 导入绝不替用户打开跳过校验
	}
	if _, verr := s.validateServerInput(ctx, preSrvIn, srvEnabled); verr != nil {
		return ServerInput{}, srvEnabled, fmt.Errorf("imported server %q rejected: %w", targetServerName, verr)
	}

	// 若需新建服务器，先为服务器凭据创建密钥，再写入数据库
	var srvAuthSecID, srvTLSKeySecID string
	var err error
	if srv.authSecretVal != "" {
		srvAuthSecID, err = secTxn.create(fmt.Sprintf("frp-%s-auth", targetServerName), srv.authSecretVal)
		if err != nil {
			return ServerInput{}, srvEnabled, fmt.Errorf("store server auth secret: %w", err)
		}
	}
	if srv.tlsClientKey != "" {
		srvTLSKeySecID, err = secTxn.create(fmt.Sprintf("frp-%s-tls-key", targetServerName), srv.tlsClientKey)
		if err != nil {
			return ServerInput{}, srvEnabled, fmt.Errorf("store server tls_client_key: %w", err)
		}
	}
	preSrvIn.AuthSecret = srvAuthSecID
	preSrvIn.TLSClientKey = srvTLSKeySecID
	validatedServerInput, verr := s.validateServerInput(ctx, preSrvIn, srvEnabled)
	if verr != nil {
		return ServerInput{}, srvEnabled, fmt.Errorf("imported server %q rejected: %w", targetServerName, verr)
	}
	return validatedServerInput, srvEnabled, nil
}

// planImportedProxies 预先决定每条 proxy 是 create / rename / skip / rejected 并仅对通过 validateProxyInputCore 的条目创建密钥。
func (s *Service) planImportedProxies(
	ctx context.Context,
	targetServerID, targetServerName string,
	proxies []parsedImportProxy,
	mode ImportConflictMode,
	secTxn *importSecretTxn,
	res *ImportConfirmResult,
) ([]plannedImportProxy, error) {
	plannedProxies := make([]plannedImportProxy, 0, len(proxies))
	usedProxyNames := map[string]bool{}
	if targetServerID != "" {
		if existing, err := s.listProxyRecords(targetServerID); err == nil {
			for _, r := range existing {
				usedProxyNames[r.GetString("name")] = true
			}
		}
	}
	for _, p := range proxies {
		if p.willReject {
			plannedProxies = append(plannedProxies, plannedImportProxy{item: p, finalName: p.name, action: "rejected"})
			continue
		}
		pp := plannedImportProxy{item: p, finalName: p.name, action: "created"}
		if usedProxyNames[p.name] {
			if mode == ConflictSkip {
				pp.action = "skipped"
				plannedProxies = append(plannedProxies, pp)
				continue
			}
			pp.finalName = allocateUniqueFromSet(p.name, usedProxyNames)
			pp.action = "renamed"
		}

		// 在创建密钥之前先走与 API 相同的 validateProxyInputCore（明文凭据/私钥 PEM/键冲突在此拦截）
		pEnabled := !p.willDisable
		preProxyIn := ProxyInput{
			Name:          pp.finalName,
			ProxyType:     p.proxyType,
			LocalIP:       p.localIP,
			LocalPort:     p.localPort,
			RemotePort:    p.remotePort,
			Subdomain:     p.subdomain,
			CustomDomains: p.customDomains,
			Transport:     p.transport,
			Plugin:        p.plugin,
			AllowUsers:    p.allowUsers,
			HealthCheck:   p.healthCheck,
			Options:       p.options,
		}
		if _, verr := s.validateProxyInputCore(ctx, preProxyIn, pEnabled, true); verr != nil {
			pp.action = "rejected"
			res.Warnings = append(res.Warnings, ImportWarning{
				Code:   WarnObjectRejected,
				Target: pp.finalName,
				Detail: verr.Error(),
			})
			plannedProxies = append(plannedProxies, pp)
			continue
		}

		usedProxyNames[pp.finalName] = true

		var err error
		if p.secretKeyVal != "" {
			if preProxyIn.SecretKey, err = secTxn.create(fmt.Sprintf("frp-%s-%s-sk", targetServerName, pp.finalName), p.secretKeyVal); err != nil {
				return nil, err
			}
		}
		if p.httpPasswordVal != "" {
			if preProxyIn.HTTPPassword, err = secTxn.create(fmt.Sprintf("frp-%s-%s-http-pwd", targetServerName, pp.finalName), p.httpPasswordVal); err != nil {
				return nil, err
			}
		}
		if p.pluginPasswordVal != "" {
			if preProxyIn.PluginPassword, err = secTxn.create(fmt.Sprintf("frp-%s-%s-plugin-pwd", targetServerName, pp.finalName), p.pluginPasswordVal); err != nil {
				return nil, err
			}
		}
		if p.pluginTLSKeyVal != "" {
			if preProxyIn.PluginTLSKey, err = secTxn.create(fmt.Sprintf("frp-%s-%s-plugin-key", targetServerName, pp.finalName), p.pluginTLSKeyVal); err != nil {
				return nil, err
			}
		}
		validatedProxy, verr := s.validateProxyInputCore(ctx, preProxyIn, pEnabled, true)
		if verr != nil {
			return nil, fmt.Errorf("imported proxy %q rejected: %w", pp.finalName, verr)
		}
		pp.validated = validatedProxy
		plannedProxies = append(plannedProxies, pp)
	}
	return plannedProxies, nil
}

func (s *Service) planImportedVisitors(
	ctx context.Context,
	targetServerID, targetServerName string,
	visitors []parsedImportVisitor,
	mode ImportConflictMode,
	secTxn *importSecretTxn,
	res *ImportConfirmResult,
) ([]plannedImportVisitor, map[string]string, error) {
	plannedVisitors := make([]plannedImportVisitor, 0, len(visitors))
	usedVisitorNames := map[string]bool{}
	if targetServerID != "" {
		if existing, err := s.listVisitorRecords(targetServerID); err == nil {
			for _, r := range existing {
				usedVisitorNames[r.GetString("name")] = true
			}
		}
	}
	visitorNameRemap := map[string]string{}
	for _, v := range visitors {
		if v.willReject {
			plannedVisitors = append(plannedVisitors, plannedImportVisitor{item: v, finalName: v.name, action: "rejected"})
			continue
		}
		pv := plannedImportVisitor{item: v, finalName: v.name, action: "created"}
		if usedVisitorNames[v.name] {
			if mode == ConflictSkip {
				pv.action = "skipped"
				plannedVisitors = append(plannedVisitors, pv)
				continue
			}
			pv.finalName = allocateUniqueFromSet(v.name, usedVisitorNames)
			pv.action = "renamed"
		}

		vEnabled := !v.willDisable
		preVisitorIn := VisitorInput{
			Name:              pv.finalName,
			VisitorType:       v.visitorType,
			ServerName:        v.serverName,
			ServerUser:        v.serverUser,
			BindAddr:          v.bindAddr,
			BindPort:          v.bindPort,
			KeepTunnelOpen:    v.keepTunnelOpen,
			FallbackTo:        "", // 第二遍按 ID 回填
			FallbackTimeoutMs: v.fallbackTimeoutMs,
			Transport:         v.transport,
		}
		if _, verr := s.validateVisitorInputCore(ctx, "", "", preVisitorIn, vEnabled, true); verr != nil {
			pv.action = "rejected"
			res.Warnings = append(res.Warnings, ImportWarning{
				Code:   WarnObjectRejected,
				Target: pv.finalName,
				Detail: verr.Error(),
			})
			plannedVisitors = append(plannedVisitors, pv)
			continue
		}

		usedVisitorNames[pv.finalName] = true
		visitorNameRemap[v.name] = pv.finalName

		if v.secretKeyVal != "" {
			var err error
			preVisitorIn.SecretKey, err = secTxn.create(fmt.Sprintf("frp-%s-visitor-%s-sk", targetServerName, pv.finalName), v.secretKeyVal)
			if err != nil {
				return nil, nil, err
			}
		}
		validatedVisitor, verr := s.validateVisitorInputCore(ctx, "", "", preVisitorIn, vEnabled, true)
		if verr != nil {
			return nil, nil, fmt.Errorf("imported visitor %q rejected: %w", pv.finalName, verr)
		}
		pv.validated = validatedVisitor
		plannedVisitors = append(plannedVisitors, pv)
	}
	return plannedVisitors, visitorNameRemap, nil
}

func (s *Service) commitImportBundleLocked(
	targetServerID, targetServerName string,
	bundle *parsedImportBundle,
	opts ImportConfirmOptions,
	srvEnabled bool,
	validatedServerInput ServerInput,
	plannedProxies []plannedImportProxy,
	plannedVisitors []plannedImportVisitor,
	visitorNameRemap map[string]string,
	res *ImportConfirmResult,
) error {
	if targetServerID != "" {
		unlockTarget := s.lockServer(targetServerID)
		defer unlockTarget()
		if err := s.ensureServerNotPublishing(targetServerID); err != nil {
			return err
		}
	}
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		effectiveSrvID := targetServerID
		if effectiveSrvID == "" {
			id, err := s.createImportedServerTx(txApp, targetServerName, bundle.server, opts, srvEnabled, validatedServerInput, res)
			if err != nil {
				return err
			}
			effectiveSrvID = id
		}
		if err := createImportedProxiesTx(txApp, effectiveSrvID, plannedProxies, res); err != nil {
			return err
		}
		return createImportedVisitorsTx(txApp, effectiveSrvID, plannedVisitors, visitorNameRemap, res)
	}); err != nil {
		return mapSaveError(err, "imported frp resource conflicts with an existing record")
	}
	return nil
}

func (s *Service) createImportedServerTx(
	txApp core.App,
	targetServerName string,
	srv parsedImportServer,
	opts ImportConfirmOptions,
	srvEnabled bool,
	validatedServerInput ServerInput,
	res *ImportConfirmResult,
) (string, error) {
	if err := s.ensureServerNameNotPublishing(targetServerName); err != nil {
		return "", err
	}
	if err := s.ensureUniqueServerNameForPlan(txApp, targetServerName, "", map[string]bool{"__import__": true}); err != nil {
		return "", err
	}
	srvCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return "", err
	}
	srvRec := core.NewRecord(srvCol)
	autoStart := opts.AutoStart && srvEnabled
	applyServerFields(srvRec, validatedServerInput, srvEnabled, autoStart)
	srvRec.Set("status", string(frpengine.ServerStateStopped))
	srvRec.Set("resolved_ips", "[]")
	srvRec.Set("resolved_at", "")
	srvRec.Set("bound_local_ip", "")
	srvRec.Set("applied", "")
	srvRec.Set("pending_delete", false)
	if srv.willDisable {
		srvRec.Set("last_error", truncateErr(strings.Join(srv.disableReasons, "; ")))
	} else {
		srvRec.Set("last_error", "")
	}
	if err := txApp.Save(srvRec); err != nil {
		return "", err
	}
	res.ServerID = srvRec.Id
	res.ServerName = targetServerName
	return srvRec.Id, nil
}

func createImportedProxiesTx(txApp core.App, targetServerID string, plannedProxies []plannedImportProxy, res *ImportConfirmResult) error {
	proxyCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return err
	}
	for _, pp := range plannedProxies {
		if pp.action == "rejected" {
			res.ProxiesRejected++
			continue
		}
		if pp.action == "skipped" {
			res.ProxiesSkipped++
			continue
		}
		pRec := core.NewRecord(proxyCol)
		pRec.Set("server", targetServerID)
		pEnabled := !pp.item.willDisable
		applyProxyFields(pRec, pp.validated, pEnabled)
		pRec.Set("boot_status", "offline")
		pRec.Set("owned_by", "")
		pRec.Set("applied", "")
		pRec.Set("pending_delete", false)
		if pp.item.willDisable {
			pRec.Set("last_error", truncateErr(strings.Join(pp.item.disableReasons, "; ")))
			res.ProxiesDisabled++
		} else {
			pRec.Set("last_error", "")
		}
		// 若与同服务器现有代理发生端口/域名冲突，导入自动降级为禁用而不丢记录（不覆盖且不损坏）
		if pEnabled {
			if cerr := checkProxyConflicts(txApp, pRec); cerr != nil {
				pRec.Set("enabled", false)
				pRec.Set("last_error", truncateErr(cerr.Error()))
				res.ProxiesDisabled++
			}
		}
		if err := txApp.Save(pRec); err != nil {
			return err
		}
		if pp.action == "renamed" {
			res.ProxiesRenamed++
		} else {
			res.ProxiesCreated++
		}
	}
	return nil
}

func createImportedVisitorsTx(
	txApp core.App,
	targetServerID string,
	plannedVisitors []plannedImportVisitor,
	visitorNameRemap map[string]string,
	res *ImportConfirmResult,
) error {
	visitorCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		return err
	}
	visitorIDByFinalName := make(map[string]string, len(plannedVisitors))
	// 先收集目标服务器上已有访问者名 -> ID，供 fallback_to 解析
	if existingVisitors, err := txApp.FindAllRecords(collections.CollectionFRPVisitors, dbx.HashExp{"server": targetServerID}); err == nil {
		for _, ev := range existingVisitors {
			visitorIDByFinalName[ev.GetString("name")] = ev.Id
		}
	}
	pendingFallbacks := make([]struct {
		rec            *core.Record
		targetOrigName string
	}, 0)

	for _, pv := range plannedVisitors {
		if pv.action == "rejected" {
			res.VisitorsRejected++
			continue
		}
		if pv.action == "skipped" {
			res.VisitorsSkipped++
			continue
		}
		vRec := core.NewRecord(visitorCol)
		vRec.Set("server", targetServerID)
		vEnabled := !pv.item.willDisable
		applyVisitorFields(vRec, pv.validated, vEnabled)
		vRec.Set("applied", "")
		vRec.Set("pending_delete", false)
		if pv.item.willDisable {
			res.VisitorsDisabled++
		} else if cerr := checkVisitorConflicts(txApp, vRec); cerr != nil {
			vRec.Set("enabled", false)
			res.VisitorsDisabled++
		}
		if err := txApp.Save(vRec); err != nil {
			return err
		}
		visitorIDByFinalName[pv.finalName] = vRec.Id
		if pv.item.fallbackTo != "" {
			pendingFallbacks = append(pendingFallbacks, struct {
				rec            *core.Record
				targetOrigName string
			}{rec: vRec, targetOrigName: pv.item.fallbackTo})
		}
		if pv.action == "renamed" {
			res.VisitorsRenamed++
		} else {
			res.VisitorsCreated++
		}
	}

	for _, pf := range pendingFallbacks {
		targetName := pf.targetOrigName
		if remapped, ok := visitorNameRemap[targetName]; ok {
			targetName = remapped
		}
		if targetID, ok := visitorIDByFinalName[targetName]; ok && targetID != pf.rec.Id {
			pf.rec.Set("fallback_to", targetID)
			if err := txApp.Save(pf.rec); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) buildImportPreview(bundle *parsedImportBundle) *ImportPreviewResponse {
	exactSrv, nameConflictSrv := s.findExistingServerForImport(bundle.server.name, bundle.server.serverAddr, bundle.server.serverPort)
	tlsOn := isServerTLSEnabled(bundle.server.transport)

	previewSrv := ImportPreviewServer{
		Name:           bundle.server.name,
		ServerAddr:     bundle.server.serverAddr,
		ServerPort:     bundle.server.serverPort,
		User:           bundle.server.user,
		AuthMethod:     bundle.server.authMethod,
		Protocol:       bundle.server.transport.Protocol,
		TLSEnabled:     tlsOn,
		SecretFields:   nonNilStrings(bundle.server.secretFields),
		WillDisable:    bundle.server.willDisable,
		DisableReasons: bundle.server.disableReasons,
		WillReject:     bundle.server.willReject,
		RejectReasons:  bundle.server.rejectReasons,
	}
	warns := append([]ImportWarning(nil), bundle.warnings...)
	existingProxies := map[string]string{}
	existingVisitors := map[string]string{}
	if exactSrv != nil {
		previewSrv.IsDuplicate = true
		previewSrv.ExistingID = exactSrv.Id
		if recs, err := s.listProxyRecords(exactSrv.Id); err == nil {
			for _, r := range recs {
				existingProxies[r.GetString("name")] = r.Id
			}
		}
		if recs, err := s.listVisitorRecords(exactSrv.Id); err == nil {
			for _, r := range recs {
				existingVisitors[r.GetString("name")] = r.Id
			}
		}
	} else if nameConflictSrv != nil {
		previewSrv.NameConflict = true
		previewSrv.ExistingID = nameConflictSrv.Id
		warns = append(warns, ImportWarning{
			Code:   WarnServerNameConflict,
			Target: bundle.server.name,
			Detail: fmt.Sprintf("server name %q already exists with a different address/port; use rename mode or change server name", bundle.server.name),
		})
	}

	proxies := make([]ImportPreviewProxy, 0, len(bundle.proxies))
	for _, p := range bundle.proxies {
		item := ImportPreviewProxy{
			Name:           p.name,
			OriginalName:   p.originalName,
			ProxyType:      p.proxyType,
			LocalIP:        p.localIP,
			LocalPort:      p.localPort,
			RemotePort:     p.remotePort,
			Subdomain:      p.subdomain,
			CustomDomains:  p.customDomains,
			PluginType:     p.pluginType,
			SecretFields:   nonNilStrings(p.secretFields),
			WillDisable:    p.willDisable,
			DisableReasons: p.disableReasons,
			WillReject:     p.willReject,
			RejectReasons:  p.rejectReasons,
		}
		if existID, dup := existingProxies[p.name]; dup {
			item.IsDuplicate = true
			item.ExistingID = existID
		}
		proxies = append(proxies, item)
	}

	visitors := make([]ImportPreviewVisitor, 0, len(bundle.visitors))
	for _, v := range bundle.visitors {
		item := ImportPreviewVisitor{
			Name:               v.name,
			OriginalName:       v.originalName,
			VisitorType:        v.visitorType,
			ServerName:         v.serverName,
			OriginalServerName: v.originalServerName,
			BindAddr:           v.bindAddr,
			BindPort:           v.bindPort,
			SecretFields:       nonNilStrings(v.secretFields),
			WillDisable:        v.willDisable,
			DisableReasons:     v.disableReasons,
			WillReject:         v.willReject,
			RejectReasons:      v.rejectReasons,
		}
		if existID, dup := existingVisitors[v.name]; dup {
			item.IsDuplicate = true
			item.ExistingID = existID
		}
		visitors = append(visitors, item)
	}

	if warns == nil {
		warns = []ImportWarning{}
	}
	return &ImportPreviewResponse{
		Format:   bundle.format,
		Server:   previewSrv,
		Proxies:  proxies,
		Visitors: visitors,
		Warnings: warns,
	}
}

// findExistingServerForImport 区分精确匹配（名称且地址端口全相同）与仅名称冲突（名称相同但地址端口不同，含其他服务器已发布 applied.Name）。
func (s *Service) findExistingServerForImport(name, addr string, port int) (exactMatch *core.Record, nameOnlyConflict *core.Record) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, nil
	}
	var exact core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"name": name, "server_addr": addr, "server_port": port}).
		Limit(1).
		One(&exact); err == nil {
		return &exact, nil
	}
	var byName core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"name": name}).
		Limit(1).
		One(&byName); err == nil {
		return nil, &byName
	}
	var all []*core.Record
	if err := s.app.RecordQuery(col).All(&all); err == nil {
		cleanName := strings.TrimSpace(name)
		for _, r := range all {
			ap, decErr := decodeAppliedServer(r)
			if decErr == nil && ap != nil && strings.TrimSpace(ap.Name) == cleanName {
				return nil, r
			}
		}
	}
	return nil, nil
}

func (s *Service) allocateUniqueServerName(base string) string {
	used := map[string]bool{}
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			for _, r := range recs {
				used[strings.ToLower(strings.TrimSpace(r.GetString("name")))] = true
				if ap, decErr := decodeAppliedServer(r); decErr == nil && ap != nil && strings.TrimSpace(ap.Name) != "" {
					used[strings.ToLower(strings.TrimSpace(ap.Name))] = true
				}
			}
		}
	}
	for _, reserved := range s.snapshotPublishingServerNames() {
		used[strings.ToLower(strings.TrimSpace(reserved))] = true
	}
	if !used[strings.ToLower(strings.TrimSpace(base))] {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[strings.ToLower(strings.TrimSpace(cand))] {
			return cand
		}
	}
	return fmt.Sprintf("%s-import", base)
}

func (s *Service) allocateUniqueSecretName(ctx context.Context, base string) (string, error) {
	clean := sanitizeSecretName(base)
	used := map[string]bool{}
	if s.secrets != nil {
		items, err := s.secrets.List(ctx)
		if err != nil {
			return "", err
		}
		for _, item := range items {
			used[item.Name] = true
		}
	}
	return allocateUniqueFromSet(clean, used), nil
}

func allocateUniqueFromSet(base string, used map[string]bool) string {
	if !used[base] {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] {
			return cand
		}
	}
	return fmt.Sprintf("%s-import", base)
}

func sanitizeSecretName(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.NewReplacer(":", "-", "/", "-", " ", "-", "\\", "-").Replace(s)
	if len(s) > 100 {
		s = s[:100]
	}
	if s == "" {
		return "frp-imported-secret"
	}
	return s
}
