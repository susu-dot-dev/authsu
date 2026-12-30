package syncout

import "context"

// Subject names one user, agent or organization.
type Subject struct {
	Kind string
	ID   string
}

// Notifier is told, after a write has committed, which subjects it changed. It returns nothing: whether a message
// went out never changes the answer to the request that made the change, and a subject it misses stays pending for
// the scheduled pass.
type Notifier func(ctx context.Context, subjects ...Subject)

// User names a user.
func User(id string) Subject { return Subject{Kind: KindUser, ID: id} }

// Agent names an agent.
func Agent(id string) Subject { return Subject{Kind: KindAgent, ID: id} }

// Org names an organization or a sandbox.
func Org(id string) Subject { return Subject{Kind: KindOrg, ID: id} }

// Notify returns a Notifier that sends each subject with the dispatcher, each as its own task of run, which is the
// platform's way of finishing work after the response. The subjects are sent independently of each other, and the
// work does not inherit the request's cancellation.
func (d *Dispatcher) Notify(run func(task func())) Notifier {
	return func(ctx context.Context, subjects ...Subject) {
		detached := context.WithoutCancel(ctx)

		for _, subject := range subjects {
			run(func() { d.Send(detached, subject.Kind, subject.ID) })
		}
	}
}

// NotifyDrain schedules one bounded drain after the response without inheriting request cancellation.
func (d *Dispatcher) NotifyDrain(run func(task func())) func(context.Context) {
	return func(ctx context.Context) {
		detached := context.WithoutCancel(ctx)
		run(func() { d.Drain(detached) })
	}
}

// NotifyAndDrain schedules direct sends followed by one bounded drain in a single task without inheriting request
// cancellation, so each direct marker is cleared before Drain reads the pending table.
func (d *Dispatcher) NotifyAndDrain(run func(task func())) Notifier {
	return func(ctx context.Context, subjects ...Subject) {
		detached := context.WithoutCancel(ctx)
		run(func() {
			for _, subject := range subjects {
				d.Send(detached, subject.Kind, subject.ID)
			}

			d.Drain(detached)
		})
	}
}
