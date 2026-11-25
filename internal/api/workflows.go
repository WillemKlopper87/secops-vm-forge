package api

import (
	"context"
	"errors"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"

	"github.com/WillemKlopper87/secops-vm-forge/internal/manifest"
	"github.com/WillemKlopper87/secops-vm-forge/internal/workflow"
)

var ErrWorkflowNotFound = errors.New("workflow not found")

// Workflows is the API's view of the orchestration engine.
type Workflows interface {
	Start(ctx context.Context, r manifest.Resolved) error
	Status(ctx context.Context, requestID string) (workflow.Status, error)
	Signal(ctx context.Context, workflowID, signal string, arg any) error
}

type TemporalWorkflows struct{ C client.Client }

func (t TemporalWorkflows) Start(ctx context.Context, r manifest.Resolved) error {
	_, err := t.C.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:                    r.Metadata.RequestID,
		TaskQueue:             workflow.TaskQueue,
		WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
	}, workflow.ProvisionVM, workflow.ProvisionInput{Resolved: r})
	return err
}

func (t TemporalWorkflows) Status(ctx context.Context, id string) (workflow.Status, error) {
	v, err := t.C.QueryWorkflow(ctx, id, "", workflow.QueryStatus)
	if err != nil {
		var nf *serviceerror.NotFound
		if errors.As(err, &nf) {
			return workflow.Status{}, ErrWorkflowNotFound
		}
		return workflow.Status{}, err
	}
	var st workflow.Status
	err = v.Get(&st)
	return st, err
}

func (t TemporalWorkflows) Signal(ctx context.Context, id, signal string, arg any) error {
	err := t.C.SignalWorkflow(ctx, id, "", signal, arg)
	var nf *serviceerror.NotFound
	if errors.As(err, &nf) {
		return ErrWorkflowNotFound
	}
	return err
}
