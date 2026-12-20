package exposure_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/Derrors/ohmynet/internal/exposure"
)

func TestUpdateServiceAndCreatePassthroughExposureNeverProduceIllegalHTTPCombo(t *testing.T) {
	t.Parallel()
	env := newExposureTestEnv(t)
	ctx := context.Background()

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	frpID, _ := env.seedFRPServer(t, "vps-race", "tok-race", true)

	// 反复并发执行 UpdateService(scheme=http) 与 CreateExposure(tls_mode=passthrough)，
	// 任一轮都不允许出现 passthrough 暴露指向 http 服务的不合法持久化组合。
	for iter := 0; iter < 40; iter++ {
		svc := env.seedService(t, fmt.Sprintf("race-svc-%d", iter), "https", "192.168.1.50", 8443)

		var (
			wg        sync.WaitGroup
			updErr    error
			createErr error
			created   *exposure.ExposureDTO
		)
		start := make(chan struct{})

		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, updErr = env.expSvc.UpdateService(ctx, "admin", "127.0.0.1", svc.ID, exposure.ServiceInput{
				Name:   svc.Name,
				Scheme: "http",
				Host:   "192.168.1.50",
				Port:   8080,
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			created, createErr = env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
				Service:           svc.ID,
				Hostname:          fmt.Sprintf("pass-%d.example.com", iter),
				Strategy:          exposure.StrategyFRP,
				TLSMode:           exposure.TLSModePassthrough,
				Access:            exposure.AccessPublic,
				DNSProvider:       provID,
				FRPServer:         frpID,
				FRPPublicIPv4:     "198.51.100.10",
				FRPVhostHTTPSPort: intPtr(8443),
			})
		}()

		close(start)
		wg.Wait()

		if updErr == nil && createErr == nil && created != nil {
			finalSvc, err := env.expSvc.GetService(ctx, svc.ID)
			if err != nil {
				t.Fatalf("iter %d get service: %v", iter, err)
			}
			finalExp, err := env.expSvc.GetExposure(ctx, created.ID)
			if err != nil {
				t.Fatalf("iter %d get exposure: %v", iter, err)
			}
			if finalSvc.Scheme == "http" && finalExp.TLSMode == exposure.TLSModePassthrough {
				t.Fatalf("iter %d illegal persisted state: passthrough exposure %s references http service %s", iter, finalExp.ID, finalSvc.ID)
			}
		}
	}
}
