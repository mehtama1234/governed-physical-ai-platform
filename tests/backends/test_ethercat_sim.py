"""Unit tests for the deterministic EtherCAT / CANopen CiA-402 PDO/SDO simulator."""

from __future__ import annotations

import unittest

from gpai.backends.streams.ethercat_sim import (
    CW_DISABLE_VOLTAGE,
    CW_ENABLE_OPERATION,
    CW_FAULT_RESET,
    CW_SHUTDOWN,
    CW_SWITCH_ON,
    ERR_CYCLE_AND_WKC,
    ERR_CYCLE_OVERRUN,
    ERR_NONE,
    ERR_WKC_MISMATCH,
    MODE_CSP,
    MODE_CST,
    CiA402State,
    EtherCATMasterSim,
    RxPDO,
    SDOAbortCode,
    SDOError,
    SDORequest,
    TxPDO,
)


class TestEtherCATStartupAndPDOExchange(unittest.TestCase):
    """Verify CiA-402 state machine startup and nominal 1 kHz PDO exchange."""

    def test_manual_cia402_startup_sequence_and_csp_exchange(self) -> None:
        master = EtherCATMasterSim(slave_ids=(1, 2), cycle_period_ms=1.0)
        self.assertEqual(master.expected_wkc, 6)
        self.assertEqual(master.slaves[1].state, CiA402State.SWITCH_ON_DISABLED)
        self.assertEqual(master.slaves[2].state, CiA402State.SWITCH_ON_DISABLED)

        # Step 1: SWITCH_ON_DISABLED -> READY_TO_SWITCH_ON
        r1 = master.exchange_cycle(
            [
                RxPDO(slave_id=1, controlword=CW_SHUTDOWN),
                RxPDO(slave_id=2, controlword=CW_SHUTDOWN),
            ],
            cycle_elapsed_ms=0.30,
        )
        self.assertFalse(r1.fault_tripped)
        self.assertEqual(r1.actual_wkc, 6)
        self.assertEqual(r1.timestamp_ms, 1.0)
        for sid in (1, 2):
            self.assertEqual(r1.tx_pdos[sid].state, CiA402State.READY_TO_SWITCH_ON)
            self.assertEqual(r1.tx_pdos[sid].actual_torque, 0.0)

        # Step 2: READY_TO_SWITCH_ON -> SWITCHED_ON
        r2 = master.exchange_cycle(
            [
                RxPDO(slave_id=1, controlword=CW_SWITCH_ON),
                RxPDO(slave_id=2, controlword=CW_SWITCH_ON),
            ],
            cycle_elapsed_ms=0.35,
        )
        self.assertFalse(r2.fault_tripped)
        self.assertEqual(r2.timestamp_ms, 2.0)
        for sid in (1, 2):
            self.assertEqual(r2.tx_pdos[sid].state, CiA402State.SWITCHED_ON)
            self.assertEqual(r2.tx_pdos[sid].actual_torque, 0.0)

        # Step 3: SWITCHED_ON -> OPERATION_ENABLED
        r3 = master.exchange_cycle(
            [
                RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_position=0.0),
                RxPDO(slave_id=2, controlword=CW_ENABLE_OPERATION, target_position=0.0),
            ],
            cycle_elapsed_ms=0.40,
        )
        self.assertFalse(r3.fault_tripped)
        self.assertEqual(r3.timestamp_ms, 3.0)
        for sid in (1, 2):
            self.assertEqual(r3.tx_pdos[sid].state, CiA402State.OPERATION_ENABLED)
            self.assertEqual(r3.tx_pdos[sid].error_code, ERR_NONE)

        # Nominal 1 kHz CSP motion for 25 cycles toward target_position=0.25 rad
        last_report = r3
        for _ in range(25):
            last_report = master.exchange_cycle(
                [
                    RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_position=0.25, mode_of_operation=MODE_CSP),
                    RxPDO(slave_id=2, controlword=CW_ENABLE_OPERATION, target_position=-0.10, mode_of_operation=MODE_CSP),
                ],
                cycle_elapsed_ms=0.60,
            )
            self.assertFalse(last_report.fault_tripped)

        self.assertAlmostEqual(last_report.tx_pdos[1].actual_position, 0.25, places=6)
        self.assertAlmostEqual(last_report.tx_pdos[2].actual_position, -0.10, places=6)
        self.assertEqual(last_report.cycle_index, 28)
        self.assertEqual(last_report.timestamp_ms, 28.0)

    def test_startup_helper_and_cst_torque_mode(self) -> None:
        master = EtherCATMasterSim(slave_ids=(1,), cycle_period_ms=1.0)
        reports = master.startup_sequence(mode_of_operation=MODE_CST)
        self.assertEqual(
            [r.tx_pdos[1].state for r in reports],
            [
                CiA402State.READY_TO_SWITCH_ON,
                CiA402State.SWITCHED_ON,
                CiA402State.OPERATION_ENABLED,
            ],
        )

        # Command 12.5 N*m torque in CST mode at exactly 1.0 ms (not an overrun)
        r = master.exchange_cycle(
            [RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=12.5, mode_of_operation=MODE_CST)],
            cycle_elapsed_ms=1.0,
        )
        self.assertFalse(r.overrun_fault)
        self.assertFalse(r.fault_tripped)
        self.assertEqual(r.tx_pdos[1].state, CiA402State.OPERATION_ENABLED)
        self.assertEqual(r.tx_pdos[1].mode_of_operation_display, MODE_CST)
        self.assertAlmostEqual(r.tx_pdos[1].actual_torque, 12.5, places=6)
        self.assertGreater(r.tx_pdos[1].actual_velocity, 0.0)
        self.assertGreater(r.tx_pdos[1].actual_position, 0.0)

    def test_pdo_binary_frame_roundtrip(self) -> None:
        rx = RxPDO(
            slave_id=3,
            controlword=CW_ENABLE_OPERATION,
            target_position=1.2345,
            target_torque=-6.75,
            mode_of_operation=MODE_CST,
        )
        self.assertEqual(RxPDO.from_bytes(rx.to_bytes()), rx)

        tx = TxPDO(
            slave_id=3,
            statusword=0x0027,
            state=CiA402State.OPERATION_ENABLED,
            actual_position=1.2,
            actual_velocity=0.4,
            actual_torque=-6.75,
            mode_of_operation_display=MODE_CST,
            error_code=ERR_NONE,
        )
        self.assertEqual(TxPDO.from_bytes(tx.to_bytes()), tx)


class TestEtherCATFaultDetection(unittest.TestCase):
    """Verify fail-closed FAULT transitions with 0.0 torque on overrun or WKC mismatch."""

    def test_cycle_overrun_trips_fault_with_zero_torque(self) -> None:
        master = EtherCATMasterSim(slave_ids=(1, 2), cycle_period_ms=1.0)
        master.startup_sequence(mode_of_operation=MODE_CST)

        # Apply active non-zero torque in nominal cycle first
        nominal = master.exchange_cycle(
            [
                RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=15.0, mode_of_operation=MODE_CST),
                RxPDO(slave_id=2, controlword=CW_ENABLE_OPERATION, target_torque=-10.0, mode_of_operation=MODE_CST),
            ],
            cycle_elapsed_ms=0.50,
        )
        self.assertAlmostEqual(nominal.tx_pdos[1].actual_torque, 15.0)
        self.assertAlmostEqual(nominal.tx_pdos[2].actual_torque, -10.0)
        pos1_before = nominal.tx_pdos[1].actual_position

        # Inject 1.05 ms cycle overrun (> 1.0 ms cycle_period_ms)
        fault_report = master.exchange_cycle(
            [
                RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=20.0, mode_of_operation=MODE_CST),
                RxPDO(slave_id=2, controlword=CW_ENABLE_OPERATION, target_torque=-20.0, mode_of_operation=MODE_CST),
            ],
            cycle_elapsed_ms=1.05,
        )
        self.assertTrue(fault_report.overrun_fault)
        self.assertFalse(fault_report.wkc_fault)
        self.assertTrue(fault_report.fault_tripped)
        self.assertIsNotNone(fault_report.fault_reason)
        for sid in (1, 2):
            tx = fault_report.tx_pdos[sid]
            self.assertEqual(tx.state, CiA402State.FAULT)
            self.assertEqual(tx.actual_torque, 0.0)
            self.assertEqual(tx.actual_velocity, 0.0)
            self.assertEqual(tx.error_code, ERR_CYCLE_OVERRUN)
            self.assertTrue(bool(tx.statusword & 0x0008))  # CiA-402 Fault bit set
        # Position must not advance on faulted cycle
        self.assertEqual(fault_report.tx_pdos[1].actual_position, pos1_before)

    def test_wkc_mismatch_trips_fault_with_zero_torque(self) -> None:
        master = EtherCATMasterSim(slave_ids=(1, 2), cycle_period_ms=1.0)
        master.startup_sequence(mode_of_operation=MODE_CST)

        # Build up active torque
        master.exchange_cycle(
            [
                RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=10.0, mode_of_operation=MODE_CST),
                RxPDO(slave_id=2, controlword=CW_ENABLE_OPERATION, target_torque=10.0, mode_of_operation=MODE_CST),
            ],
            cycle_elapsed_ms=0.40,
        )

        # Inject WKC mismatch (actual_wkc=4 < expected_wkc=6)
        fault_report = master.exchange_cycle(
            [
                RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=10.0, mode_of_operation=MODE_CST),
                RxPDO(slave_id=2, controlword=CW_ENABLE_OPERATION, target_torque=10.0, mode_of_operation=MODE_CST),
            ],
            cycle_elapsed_ms=0.40,
            actual_wkc=4,
        )
        self.assertFalse(fault_report.overrun_fault)
        self.assertTrue(fault_report.wkc_fault)
        self.assertTrue(fault_report.fault_tripped)
        for sid in (1, 2):
            self.assertEqual(fault_report.tx_pdos[sid].state, CiA402State.FAULT)
            self.assertEqual(fault_report.tx_pdos[sid].actual_torque, 0.0)
            self.assertEqual(fault_report.tx_pdos[sid].error_code, ERR_WKC_MISMATCH)

    def test_missing_slave_pdo_causes_wkc_fault(self) -> None:
        master = EtherCATMasterSim(slave_ids=(1, 2), cycle_period_ms=1.0)
        master.startup_sequence(mode_of_operation=MODE_CST)

        # Only provide RxPDO for slave 1 -> computed WKC is 3 < expected 6
        report = master.exchange_cycle(
            [RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=5.0, mode_of_operation=MODE_CST)],
            cycle_elapsed_ms=0.30,
        )
        self.assertTrue(report.wkc_fault)
        self.assertEqual(report.actual_wkc, 3)
        self.assertEqual(report.expected_wkc, 6)
        for sid in (1, 2):
            self.assertEqual(report.tx_pdos[sid].state, CiA402State.FAULT)
            self.assertEqual(report.tx_pdos[sid].actual_torque, 0.0)

    def test_simultaneous_overrun_and_wkc_fault_and_reset_recovery(self) -> None:
        master = EtherCATMasterSim(slave_ids=(1,), cycle_period_ms=1.0)
        master.startup_sequence(mode_of_operation=MODE_CST)

        # Simultaneous overrun + WKC drop
        fault_report = master.exchange_cycle(
            [RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=18.0, mode_of_operation=MODE_CST)],
            cycle_elapsed_ms=1.75,
            actual_wkc=1,
        )
        self.assertTrue(fault_report.overrun_fault)
        self.assertTrue(fault_report.wkc_fault)
        self.assertEqual(fault_report.tx_pdos[1].state, CiA402State.FAULT)
        self.assertEqual(fault_report.tx_pdos[1].actual_torque, 0.0)
        self.assertEqual(fault_report.tx_pdos[1].error_code, ERR_CYCLE_AND_WKC)

        # Attempting to command torque while faulted without reset stays in FAULT with 0.0 torque
        still_faulted = master.exchange_cycle(
            [RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=18.0, mode_of_operation=MODE_CST)],
            cycle_elapsed_ms=0.30,
        )
        self.assertEqual(still_faulted.tx_pdos[1].state, CiA402State.FAULT)
        self.assertEqual(still_faulted.tx_pdos[1].actual_torque, 0.0)

        # Rising-edge fault reset returns drive to SWITCH_ON_DISABLED
        reset_reports = master.fault_reset()
        self.assertEqual(reset_reports[-1].tx_pdos[1].state, CiA402State.SWITCH_ON_DISABLED)
        self.assertEqual(reset_reports[-1].tx_pdos[1].error_code, ERR_NONE)
        self.assertEqual(reset_reports[-1].tx_pdos[1].actual_torque, 0.0)

        # Re-run startup to regain OPERATION_ENABLED
        re_enabled = master.startup_sequence(mode_of_operation=MODE_CST)
        self.assertEqual(re_enabled[-1].tx_pdos[1].state, CiA402State.OPERATION_ENABLED)


class TestEtherCATSDOValidation(unittest.TestCase):
    """Verify acyclic SDO parameter read/write validation and runtime effect."""

    def test_sdo_read_and_write_updates_drive_limits(self) -> None:
        master = EtherCATMasterSim(slave_ids=(1,), cycle_period_ms=1.0)

        # Read standard identity & status objects
        dev_type = master.read_sdo(1, 0x1000, 0x00)
        self.assertTrue(dev_type.ok)
        self.assertEqual(dev_type.value, 0x00020192)

        dev_name = master.sdo_transfer(SDORequest(slave_id=1, index=0x1008, subindex=0x00, is_write=False))
        self.assertEqual(dev_name.value, "GPAI-CiA402-Servo")

        # Write Max Torque (0x6072:00) to 8.0 N*m and verify clamping in CST mode
        write_resp = master.write_sdo(1, 0x6072, 0x00, 8.0)
        self.assertTrue(write_resp.ok)
        self.assertEqual(write_resp.value, 8.0)
        self.assertEqual(master.read_sdo(1, 0x6072, 0x00).value, 8.0)

        master.startup_sequence(mode_of_operation=MODE_CST)
        r = master.exchange_cycle(
            [RxPDO(slave_id=1, controlword=CW_ENABLE_OPERATION, target_torque=25.0, mode_of_operation=MODE_CST)],
            cycle_elapsed_ms=0.4,
        )
        self.assertAlmostEqual(r.tx_pdos[1].actual_torque, 8.0, places=6)

        # Verify live statusword (0x6041) reflects OPERATION_ENABLED via SDO read
        self.assertEqual(master.read_sdo(1, 0x6041, 0x00).value, 0x0027)

    def test_sdo_validation_rejects_invalid_operations(self) -> None:
        master = EtherCATMasterSim(slave_ids=(1,), cycle_period_ms=1.0)

        # Read-only object write -> READ_ONLY
        with self.assertRaises(SDOError) as ctx_ro:
            master.write_sdo(1, 0x1000, 0x00, 0x1234)
        self.assertEqual(ctx_ro.exception.abort_code, SDOAbortCode.READ_ONLY)

        # Missing object index -> OBJECT_NOT_FOUND
        with self.assertRaises(SDOError) as ctx_obj:
            master.read_sdo(1, 0x9999, 0x00)
        self.assertEqual(ctx_obj.exception.abort_code, SDOAbortCode.OBJECT_NOT_FOUND)

        # Missing subindex on existing index -> SUBINDEX_NOT_FOUND
        with self.assertRaises(SDOError) as ctx_sub:
            master.read_sdo(1, 0x607D, 0x09)
        self.assertEqual(ctx_sub.exception.abort_code, SDOAbortCode.SUBINDEX_NOT_FOUND)

        # Out-of-range Max Torque -> VALUE_RANGE_EXCEEDED
        with self.assertRaises(SDOError) as ctx_rng:
            master.write_sdo(1, 0x6072, 0x00, 9999.0)
        self.assertEqual(ctx_rng.exception.abort_code, SDOAbortCode.VALUE_RANGE_EXCEEDED)

        # Unsupported mode of operation -> VALUE_RANGE_EXCEEDED
        with self.assertRaises(SDOError) as ctx_mode:
            master.write_sdo(1, 0x6060, 0x00, 99)
        self.assertEqual(ctx_mode.exception.abort_code, SDOAbortCode.VALUE_RANGE_EXCEEDED)

        # Type mismatch (string written to float parameter) -> TYPE_MISMATCH
        with self.assertRaises(SDOError) as ctx_type:
            master.write_sdo(1, 0x6072, 0x00, "not-a-float")
        self.assertEqual(ctx_type.exception.abort_code, SDOAbortCode.TYPE_MISMATCH)

        # Unknown slave -> GENERAL_ERROR
        with self.assertRaises(SDOError) as ctx_slave:
            master.read_sdo(99, 0x1000, 0x00)
        self.assertEqual(ctx_slave.exception.abort_code, SDOAbortCode.GENERAL_ERROR)

        # Write request with value=None rejected at SDORequest construction
        with self.assertRaises(ValueError):
            SDORequest(slave_id=1, index=0x6072, subindex=0x00, is_write=True, value=None)


if __name__ == "__main__":
    unittest.main()
