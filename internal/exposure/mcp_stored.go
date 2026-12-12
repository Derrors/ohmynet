package exposure

import (
	"context"
)

// ListExposuresStored 供 M6c MCP 只读工具读取已存储的 Exposure 列表（D4/D9）：
// 仅读取数据库已存储记录，绝不触发 RefreshExposureStatus 或 ObservePortMapping，并剥离凭据引用与内部指纹。
func (s *Service) ListExposuresStored(ctx context.Context) ([]ExposureDTO, error) {
	items, err := s.ListExposures(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		scrubExposureForStoredRead(&items[i])
	}
	return items, nil
}

// GetExposureStored 供 M6c MCP 只读工具读取单个 Exposure 及其已存储的 status_detail（D4/D9）：
// 绝不触发健康检查、SOAP 调用或任何网络请求，并剥离凭据引用与内部指纹。
func (s *Service) GetExposureStored(ctx context.Context, id string) (*ExposureDTO, error) {
	item, err := s.GetExposure(ctx, id)
	if err != nil {
		return nil, err
	}
	scrubExposureForStoredRead(item)
	return item, nil
}

func scrubExposureForStoredRead(d *ExposureDTO) {
	if d == nil {
		return
	}
	// D9：不暴露密钥引用字段与内部计算指纹。
	d.BasicAuth = ""
	d.PlanFingerprint = ""
}
