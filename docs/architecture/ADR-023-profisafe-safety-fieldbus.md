# ADR-023: Industrial Safety-PLC Fieldbus Bridge (PROFIsafe PDU & Fail-Safe Passivation)

- **Status:** Accepted (`v7.0.0`)
- **Context:** Industrial robot cells communicate over Safety-PLC fieldbuses (PROFIsafe / CIP Safety) where corrupted frames, dropped/replayed sequence numbers, or watchdog timeouts must immediately passivate outputs to zero energy (`FV_activated`).
- **Decision:** Implement `PROFIsafeFrame`, `PROFIsafeDevice`, and `IndustrialFieldbusSafetyGateway` (`src/gpai/backends/safety_fieldbus.py`) enforcing CRC-32, consecutive monitoring numbers, watchdog timeout, E-Stop passivation, and dual-channel operator reintegration (`Mission AE`).
- **Consequences:** Provides a deterministic, fail-closed Safety-PLC fieldbus contract complementing EtherCAT and OPC-UA.
