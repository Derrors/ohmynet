package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"gopkg.in/yaml.v3"
)

const deployedArtifactVersion = 1

// DeployedArtifact 表示实例最近一次成功 Apply/回滚/补建后实际部署到 NAS 的代理配置记录（M4b A3）。
// 仅加密存储在密钥库（kind="proxy"），mihomo_instances.last_proxy_apply_state 仅保存 deployed_ref 引用，绝不存明文。
// 按设备订阅完全基于此记录生成，不读取 proxy_sources、proxy_nodes_manual、proxy_groups、proxy_rules 等业务表。
type DeployedArtifact struct {
	Version            int               `json:"version"`
	DeployedAt         string            `json:"deployed_at"`
	ConfigSHA256       string            `json:"config_sha256"`
	Sections           map[string]string `json:"sections"`
	ManagedDirectRules []string          `json:"managed_direct_rules,omitempty"`
	ProviderFiles      map[string]string `json:"provider_files,omitempty"`
	SourceUserInfos    []UserInfo        `json:"source_userinfos,omitempty"`
}

// ExtractDeployedArtifactFromFiles 从已部署的 config.yaml 与 ohmynet-providers/*.yaml 文件提取
// 仅含 5 个接管键（不含 NAS 非接管键）、分离出的托管 rule_direct 与 provider 文件内容的 DeployedArtifact（D4 / A3）。
func ExtractDeployedArtifactFromFiles(
	configBytes []byte,
	providerFiles map[string][]byte,
	sourceUserInfos []UserInfo,
	deployedAt string,
) (*DeployedArtifact, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(configBytes, &doc); err != nil {
		return nil, fmt.Errorf("parse deployed config yaml: %w", err)
	}
	root := unwrapYAMLDocument(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, errors.New("deployed config yaml root must be a mapping")
	}

	canonicalManaged := map[string]string{
		"proxies":         "proxies",
		"proxy-providers": "proxy-providers",
		"proxy-groups":    "proxy-groups",
		"rule-providers":  "rule-providers",
		"rules":           "rules",
	}

	art := &DeployedArtifact{
		Version:      deployedArtifactVersion,
		DeployedAt:   deployedAt,
		ConfigSHA256: sha256HexBytes(configBytes),
		Sections:     make(map[string]string, 5),
	}

	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode := root.Content[i]
		vNode := root.Content[i+1]
		canonical, ok := canonicalManaged[NormalizeMihomoKey(kNode.Value)]
		if !ok {
			continue
		}

		if canonical == "rules" {
			var managedRules []string
			userSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			if vNode.Kind == yaml.SequenceNode {
				for _, item := range vNode.Content {
					ruleText := strings.TrimSpace(item.Value)
					if ruleText == "" {
						continue
					}
					if strings.Contains(item.LineComment, ManagedRuleCommentPrefix) || strings.Contains(item.HeadComment, ManagedRuleCommentPrefix) {
						managedRules = append(managedRules, ruleText)
						continue
					}
					userSeq.Content = append(userSeq.Content, &yaml.Node{
						Kind:  yaml.ScalarNode,
						Tag:   "!!str",
						Value: ruleText,
					})
				}
			}
			art.ManagedDirectRules = managedRules
			encoded, err := encodeSingleSectionYAML("rules", userSeq)
			if err != nil {
				return nil, fmt.Errorf("encode deployed rules section: %w", err)
			}
			art.Sections["rules"] = encoded
			continue
		}

		encoded, err := encodeSingleSectionYAML(canonical, cloneYAMLNodeNoComments(vNode))
		if err != nil {
			return nil, fmt.Errorf("encode deployed section %s: %w", canonical, err)
		}
		art.Sections[canonical] = encoded
	}

	if len(providerFiles) > 0 {
		names := make([]string, 0, len(providerFiles))
		for fn := range providerFiles {
			names = append(names, fn)
		}
		sort.Strings(names)
		art.ProviderFiles = make(map[string]string, len(names))
		for _, fn := range names {
			art.ProviderFiles[fn] = string(providerFiles[fn])
		}
	}

	if len(sourceUserInfos) > 0 {
		art.SourceUserInfos = append([]UserInfo(nil), sourceUserInfos...)
	}
	return art, nil
}

func encodeSingleSectionYAML(key string, val *yaml.Node) (string, error) {
	if val == nil {
		return "", nil
	}
	m := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
		Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			val,
		},
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(m); err != nil {
		_ = enc.Close()
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func unwrapYAMLDocument(doc *yaml.Node) *yaml.Node {
	if doc == nil {
		return nil
	}
	if doc.Kind == yaml.DocumentNode {
		if len(doc.Content) == 0 {
			return nil
		}
		return doc.Content[0]
	}
	return doc
}

func cloneYAMLNodeNoComments(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	cp := &yaml.Node{
		Kind:  n.Kind,
		Style: n.Style,
		Tag:   n.Tag,
		Value: n.Value,
	}
	if len(n.Content) > 0 {
		cp.Content = make([]*yaml.Node, len(n.Content))
		for i, ch := range n.Content {
			cp.Content[i] = cloneYAMLNodeNoComments(ch)
		}
	}
	return cp
}

// collectDeployedUserInfos 仅在 Apply / 补建时刻收集当前生效的订阅来源流量信息并随已部署记录一并归档，
// 后续设备订阅下发不再读取 proxy_sources / proxy_snapshots 表（A3）。
func (s *Service) collectDeployedUserInfos(instanceID string, providerFiles map[string][]byte) []UserInfo {
	if len(providerFiles) == 0 {
		return nil
	}
	srcs, err := s.listSourceRecords(instanceID)
	if err != nil || len(srcs) == 0 {
		return nil
	}
	var out []UserInfo
	for _, src := range srcs {
		if !src.GetBool("enabled") || src.GetString("kind") != SourceKindSubscription {
			continue
		}
		// 仅采集实际出现在本次已部署 provider 文件中的订阅来源
		if _, ok := providerFiles[src.Id+".yaml"]; !ok {
			continue
		}
		ui := decodeJSONField[UserInfo](src, "userinfo")
		if ui.Total > 0 || ui.Expire > 0 || ui.Upload > 0 || ui.Download > 0 {
			out = append(out, ui)
		}
	}
	return out
}

// SetBeforeSaveDeployedHookForTest 仅供内部并发交错测试在写入已部署记录前注入时序控制钩子（M3）。
func (s *Service) SetBeforeSaveDeployedHookForTest(fn func(instanceID string)) {
	s.beforeSaveDeployedHook = fn
}

func (s *Service) saveDeployedArtifactLocked(ctx context.Context, actor, ip, instanceID, mode string, configBytes []byte, providerFiles map[string][]byte) (*DeployedArtifact, error) {
	recordSaveFailure := func(cause error) error {
		// M2：保存失败（含 M3 并发哈希移动）时必须清空旧的 deployed_ref 并删除旧密钥，
		// 使后续 /sub 拉取在磁盘哈希一致时能够触发哈希补建，而非永久下发旧内容。
		s.clearDeployedArtifactRefLocked(ctx, actor, ip, instanceID)
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "proxy.deployed_artifact.save_failed",
			Target: instanceID,
			Result: audit.ResultError,
			Detail: map[string]any{
				"instance_id": instanceID,
				"mode":        mode,
				"error":       redact.TextWithKey(s.redactKey, cause.Error()),
			},
			IP: ip,
		})
		return cause
	}

	if s.secrets == nil {
		return nil, recordSaveFailure(errors.New("secret store unavailable for deployed artifact"))
	}
	if s.beforeSaveDeployedHook != nil {
		s.beforeSaveDeployedHook(instanceID)
	}
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, recordSaveFailure(err)
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	userInfos := s.collectDeployedUserInfos(inst.Id, providerFiles)
	art, err := ExtractDeployedArtifactFromFiles(configBytes, providerFiles, userInfos, nowStr)
	if err != nil {
		return nil, recordSaveFailure(err)
	}

	// M3：保存前核对实例当前 last_proxy_apply_sha256，防止并发写盘推进后较晚的旧记录覆盖较新的已部署记录。
	lastApplySHA := strings.TrimSpace(inst.GetString("last_proxy_apply_sha256"))
	if lastApplySHA != "" && lastApplySHA != art.ConfigSHA256 {
		return nil, recordSaveFailure(fmt.Errorf("%w: instance config hash moved on before deployed artifact could be saved (artifact=%s, current=%s)", ErrExternalModification, art.ConfigSHA256, lastApplySHA))
	}

	rawJSON, err := json.Marshal(art)
	if err != nil {
		return nil, recordSaveFailure(fmt.Errorf("marshal deployed artifact: %w", err))
	}

	state := decodeProxyApplyState(inst.GetRaw("last_proxy_apply_state"))
	prevRef := strings.TrimSpace(state.DeployedRef)
	secID, err := s.createOrUpdateManagedSecret(ctx, actor, ip, prevRef, "proxy-deployed-"+inst.Id, string(rawJSON))
	if err != nil {
		return nil, recordSaveFailure(fmt.Errorf("encrypt deployed artifact: %w", err))
	}

	state.DeployedRef = secID
	state.DeployedAt = nowStr
	inst.Set("last_proxy_apply_state", state)
	if lastApplySHA == "" {
		inst.Set("last_proxy_apply_sha256", art.ConfigSHA256)
	}
	if err := s.app.Save(inst); err != nil {
		if prevRef == "" && secID != "" {
			_ = s.secrets.Delete(ctx, actor, ip, secID)
		}
		return nil, recordSaveFailure(fmt.Errorf("save deployed_ref on instance: %w", err))
	}

	// 删除被替换掉的旧密钥，并清扫该实例残留的 proxy-deployed-* 孤儿密钥。
	if prevRef != "" && prevRef != secID {
		_ = s.secrets.Delete(ctx, actor, ip, prevRef)
	}
	if cleanErr := s.cleanupDeployedArtifactSecrets(ctx, actor, ip, inst.Id, secID); cleanErr != nil && s.logger != nil {
		s.logger.Warn("failed to clean up superseded proxy deployed artifact secrets", "instance_id", inst.Id, "error", cleanErr)
	}
	s.invalidateDeviceSubCacheForInstance(inst.Id)
	return art, nil
}

// clearDeployedArtifactRefLocked 清空实例上的 deployed_ref / deployed_at 并删除关联及残留的 proxy-deployed-* 密钥。
func (s *Service) clearDeployedArtifactRefLocked(ctx context.Context, actor, ip, instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	var oldRef string
	if inst, err := s.findInstance(id); err == nil {
		st := decodeProxyApplyState(inst.GetRaw("last_proxy_apply_state"))
		oldRef = strings.TrimSpace(st.DeployedRef)
		if oldRef != "" || st.DeployedAt != "" {
			st.DeployedRef = ""
			st.DeployedAt = ""
			inst.Set("last_proxy_apply_state", st)
			if saveErr := s.app.Save(inst); saveErr != nil && s.logger != nil {
				s.logger.Warn("failed to clear deployed_ref on instance", "instance_id", id, "error", saveErr)
			}
		}
	}
	if oldRef != "" && s.secrets != nil {
		_ = s.secrets.Delete(ctx, actor, ip, oldRef)
	}
	if cleanErr := s.cleanupDeployedArtifactSecrets(ctx, actor, ip, id, ""); cleanErr != nil && s.logger != nil {
		s.logger.Warn("failed to clean up proxy deployed artifact secrets", "instance_id", id, "error", cleanErr)
	}
	s.invalidateDeviceSubCacheForInstance(id)
}

// invalidateDeployedArtifactLocked 在重新导入或切出 full 模式后使旧已部署记录失效并清理密钥。
func (s *Service) invalidateDeployedArtifactLocked(ctx context.Context, actor, ip, instanceID string) {
	s.clearDeployedArtifactRefLocked(ctx, actor, ip, instanceID)
}

// cleanupDeployedArtifactSecrets 删除密钥库中属于指定实例、且不是 keepSecretID 的所有 proxy-deployed-<instanceID>* 密钥。
func (s *Service) cleanupDeployedArtifactSecrets(ctx context.Context, actor, ip, instanceID, keepSecretID string) error {
	if s.secrets == nil {
		return nil
	}
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	metas, err := s.secrets.List(ctx)
	if err != nil {
		return fmt.Errorf("list deployed artifact secrets for instance %s: %w", id, err)
	}
	prefix := "proxy-deployed-" + id
	keep := strings.TrimSpace(keepSecretID)
	var errs []error
	for _, m := range metas {
		if m.Kind != secret.KindProxy {
			continue
		}
		if keep != "" && m.ID == keep {
			continue
		}
		if m.Name == prefix || strings.HasPrefix(m.Name, prefix+"-") {
			if delErr := s.secrets.Delete(ctx, actor, ip, m.ID); delErr != nil && !errors.Is(delErr, secret.ErrNotFound) {
				errs = append(errs, fmt.Errorf("delete deployed artifact secret %s: %w", m.ID, delErr))
			}
		}
	}
	return errors.Join(errs...)
}

// LoadOrBackfillDeployedArtifact 加载实例的加密已部署记录（A3）：
//   - 若已存在 deployed_ref：从密钥库解密返回，并检测磁盘 config.yaml 是否存在外部漂移；
//   - 若缺失 deployed_ref（例如从 M4a 升级的实例）：若当前磁盘 config.yaml 哈希等于 last_proxy_apply_sha256，
//     从现有文件补建加密记录并写审计（proxy.deployed_artifact.backfill）；否则返回 ErrDeployedArtifactMissing。
func (s *Service) LoadOrBackfillDeployedArtifact(ctx context.Context, instanceID string) (art *DeployedArtifact, drifted bool, err error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, false, err
	}
	state := decodeProxyApplyState(inst.GetRaw("last_proxy_apply_state"))
	lastApplySHA := strings.TrimSpace(inst.GetString("last_proxy_apply_sha256"))

	var (
		curCfgSHA string
		readErr   error
	)
	if s.mihomoConfig != nil && inst.GetBool("manage_config") {
		curCfgSHA, _, readErr = s.mihomoConfig.ReadConfigAndProviderSHAs(ctx, inst.Id)
	}

	if strings.TrimSpace(state.DeployedRef) != "" {
		plain, rErr := s.resolveProxySecret(ctx, state.DeployedRef)
		if rErr != nil {
			return nil, false, fmt.Errorf("decrypt deployed artifact: %w", rErr)
		}
		var loaded DeployedArtifact
		if uErr := json.Unmarshal([]byte(plain), &loaded); uErr != nil {
			return nil, false, fmt.Errorf("unmarshal deployed artifact: %w", uErr)
		}
		if readErr == nil && curCfgSHA != "" {
			if (lastApplySHA != "" && curCfgSHA != lastApplySHA) || (loaded.ConfigSHA256 != "" && curCfgSHA != loaded.ConfigSHA256) {
				drifted = true
			}
		}
		return &loaded, drifted, nil
	}

	// M4a 遗留实例补建路径（A3）：仅当磁盘文件与 last_proxy_apply_sha256 完全一致时允许自动补建。
	if s.mihomoConfig == nil || readErr != nil || lastApplySHA == "" || curCfgSHA == "" || curCfgSHA != lastApplySHA {
		return nil, false, ErrDeployedArtifactMissing
	}

	lock := s.instanceLock(inst.Id)
	lock.Lock()
	defer lock.Unlock()

	// 加锁后二次确认，避免并发重复补建。
	freshInst, err := s.findInstance(inst.Id)
	if err != nil {
		return nil, false, err
	}
	freshState := decodeProxyApplyState(freshInst.GetRaw("last_proxy_apply_state"))
	if strings.TrimSpace(freshState.DeployedRef) != "" {
		plain, rErr := s.resolveProxySecret(ctx, freshState.DeployedRef)
		if rErr != nil {
			return nil, false, fmt.Errorf("decrypt deployed artifact: %w", rErr)
		}
		var loaded DeployedArtifact
		if uErr := json.Unmarshal([]byte(plain), &loaded); uErr != nil {
			return nil, false, fmt.Errorf("unmarshal deployed artifact: %w", uErr)
		}
		return &loaded, false, nil
	}

	curCfg, curCfgSHA, curProvs, _, readErr := s.mihomoConfig.ReadConfigAndProviders(ctx, inst.Id)
	if readErr != nil || curCfgSHA != strings.TrimSpace(freshInst.GetString("last_proxy_apply_sha256")) {
		return nil, false, ErrDeployedArtifactMissing
	}

	built, err := s.saveDeployedArtifactLocked(ctx, audit.SystemActor(ModuleName), "127.0.0.1", inst.Id, "backfill", curCfg, curProvs)
	if err != nil {
		return nil, false, err
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "proxy.deployed_artifact.backfill",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":         inst.Id,
			"instance_name":       freshInst.GetString("name"),
			"config_sha256":       built.ConfigSHA256,
			"provider_file_count": len(built.ProviderFiles),
		},
		IP: "127.0.0.1",
	})
	return built, false, nil
}
