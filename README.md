# leo-network-resilience-simulator
A Python simulation for evaluating the availability and resilience of a Low Earth Orbit satellite communication network under different disruption scenarios.

The model represents a network consisting of one Mission Control Centre and three fixed gateway stations. It evaluates how interference, gateway failures, and corrupted user demand reports affect network capacity, service availability, and fairness. It also examines how different defensive mechanisms can improve network performance.

## Overview

The simulator models a simplified satellite communication network with:

- **1 Mission Control Centre (MCC):** Coordinates network capacity allocation and user scheduling.
- **3 Gateway stations:** Provide communication capacity across three geographic zones.
- **1,000 user terminals:** Distributed across the North, Central, and South zones.
- **Satellite beam capacity:** Limits the total available transmission capacity.

The simulation follows the relationship between link quality, available capacity, resource allocation, and actual user demand. A user is considered unserved when the delivered data falls below their individual minimum service requirement.

## Simulation Model

The model consists of six main sections within `sse.py`:

| Section | Description |
|---|---|
| Configuration | Defines network capacities, demand, transmission modes, and simulation parameters. |
| Users | Generates user terminals and distributes them across geographic zones. |
| Link Model | Calculates signal quality, spectral efficiency, and block error rates. |
| Scheduler | Allocates available capacity according to reported user demand and selected scheduling mechanisms. |
| Simulation | Evaluates network performance under a given threat and defence configuration. |
| Scenarios | Defines disruption scenarios and runs comparative performance analyses. |

## Threat Scenarios

The simulator evaluates several types of network disruption:

- **RF Jamming and Interference:** Degrades communication link quality and increases transmission errors.
- **Gateway Disruption:** Simulates the loss of a gateway station and its available capacity.
- **Demand Data Corruption:** Models falsified user demand reports that affect resource allocation.
- **Combined Disruption:** Combines interference, burst corruption, and falsified demand reports with a gateway failure.
- **Targeted Attack:** Combines stronger interference, subtle and direct demand manipulation, and gateway disruption.

An escalation analysis also evaluates the effect of increasing attack intensity.

## Defensive Mechanisms

The model includes eight configurable countermeasures:

| Defence | Purpose |
|---|---|
| Adaptive MODCOD | Selects a more robust transmission mode under degraded link conditions. |
| Interference Avoidance | Reduces interference impact through frequency hopping, with a capacity cost. |
| Automatic Repeat Request (ARQ) | Retransmits unsuccessful data blocks. |
| Report Validation | Checks reported demand against historical estimates. |
| Admission Control | Prioritizes minimum service requirements before allocating remaining capacity. |
| Standby Gateway | Adds spare gateway capacity when an existing gateway fails. |
| Robust Emergency MODCOD | Introduces a lower-rate transmission mode for severe interference conditions. |
| Satellite Diversity | Uses a second satellite link when visibility and other conditions allow. |

The simulator compares an unprotected configuration against a configuration with all defensive mechanisms enabled. It also evaluates the individual contribution of each defence.

## Performance Metrics

Network performance is evaluated using the following metrics:

- **Unserved Users:** Number of terminals receiving less than their individual minimum service requirement.
- **Delivered Throughput:** Total successfully delivered data across all users.
- **Fairness Index:** Jain's fairness index, measuring how evenly service is distributed among users.
- **P95 Unserved Users:** 95th-percentile unserved-user result across simulation runs.
- **Zone Availability:** Percentage of users meeting their minimum service requirement in each geographic zone.

## Monte Carlo Analysis

Each scenario is evaluated through repeated simulation runs using different random seeds. The default configuration uses 100 runs per scenario.

Random streams are separated for user generation, demand reports, burst events, and transmission errors. This allows different defence configurations to be compared under consistent random conditions.

The results include average performance metrics and P95 outcomes to provide a broader view of network behaviour under uncertainty.

## Installation and Usage

The simulator uses only the Python standard library. No external packages are required.

**Requirements:** Python 3.7 or later.

Clone the repository:

```bash
git clone https://github.com/irembilen/leo-network-resilience-simulator.git
cd leo-network-resilience-simulator
```

Run the simulation:

```bash
python sse.py
```

The program prints five result tables:

1. Unprotected versus protected performance across all threat scenarios.
2. Incremental impact of enabling defensive mechanisms.
3. Performance impact of removing individual defences.
4. Network performance under escalating targeted attacks.
5. Service availability across the three geographic zones.

## Configuration

Network parameters, threat definitions, defence settings, and assumption profiles can be modified directly in `sse.py`.

Two defence assumption profiles are available:

- `optimistic`: Uses the default defensive performance parameters.
- `conservative`: Applies less favourable assumptions for selected defensive mechanisms.

The default active profile is `conservative`.

To change the profile, modify:

```python
ACTIVE_PROFILE = "conservative"
```

## Model Scope and Limitations

This is an abstract, non-radiating simulation model intended for comparative analysis and educational experimentation.

RF values, capacities, error rates, and defensive performance parameters are illustrative assumptions, not measurements from an operational satellite network.

The simulator does not perform orbital propagation, detailed antenna modelling, physical RF link-budget calculations, or hardware-in-the-loop testing. Its purpose is to study how different disruption scenarios and resource-allocation strategies influence network-level service availability and resilience.

## Technologies

- Python
- Monte Carlo Simulation
- Statistical Analysis
- Dataclasses
- Standard Python Library

## Author

**Irem Bilen**

GitHub: [@irembilen](https://github.com/irembilen)
