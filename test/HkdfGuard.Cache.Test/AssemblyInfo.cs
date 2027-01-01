// Tests here turn on the shared, static EnableSensitiveLogging flag, and others assert what a failure
// shows while it is off (FailureRedactionTests). xUnit runs test classes in parallel by default, so
// without this they would race.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
