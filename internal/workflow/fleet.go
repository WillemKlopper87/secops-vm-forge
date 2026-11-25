package workflow

import (
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/WillemKlopper87/secops-vm-forge/internal/activities"
)

const (
	FleetHealthID       = "forge-fleet-health"
	FleetHealthSchedule = "17 * * * *" // hourly; off the hour to spread load
)

// FleetHealth runs as a Temporal cron workflow: one CheckFleet per tick.
func FleetHealth(ctx workflow.Context) (activities.FleetReport, error) {
	var a *activities.Activities
	actx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 45 * time.Minute,
		HeartbeatTimeout:    5 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 2},
	})
	var rep activities.FleetReport
	err := workflow.ExecuteActivity(actx, a.CheckFleet).Get(ctx, &rep)
	workflow.GetLogger(ctx).Info("fleet health", "checked", rep.Checked, "unhealthy", rep.Unhealthy, "changed", rep.Changed, "skipped", rep.Skipped)
	return rep, err
}
