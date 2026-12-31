section: Fixed

- **Scheduler preemption keeps pods that do not free the contended resource**: When a higher-priority pod could not fit, preemption removed lower-priority pods in priority order and stopped only once the node fit, without putting back pods whose removal was unnecessary. A default-priority pod (priority 0) outside the test namespace could therefore be preempted before a priority 1 pod that held the requested extended resource, which deleted the conformance runner pod. Preemption now reprieves victims, highest priority first, whenever the preemptor still fits without them.
