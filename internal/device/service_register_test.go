package device_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

type stubPortMappingModule struct{}

func (stubPortMappingModule) Name() string { return device.ModuleNamePortMapping }
func (stubPortMappingModule) ApplyChange(context.Context, reconcile.Change) error {
	return nil
}
func (stubPortMappingModule) RevertChange(context.Context, reconcile.Change) error {
	return nil
}

func TestNewServiceReturnsReconcilerRegisterError(t *testing.T) {
	app := pbtest.NewApp(t)
	exec := reconcile.NewExecutor(nil)
	if err := exec.Register(stubPortMappingModule{}); err != nil {
		t.Fatalf("pre-register stub: %v", err)
	}

	_, err := device.NewService(device.ServiceConfig{
		App:        app,
		Reconciler: exec,
	})
	if !errors.Is(err, reconcile.ErrModuleAlreadyRegistered) {
		t.Fatalf("expected ErrModuleAlreadyRegistered from device.NewService, got %v", err)
	}
}
