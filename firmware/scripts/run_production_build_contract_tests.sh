#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python_command="${PYTHON:-python3}"
"${python_command}" -m unittest -v \
    "${script_dir}/tests/test_scons_execution_trace.py" \
    "${script_dir}/tests/test_scons_execution_trace_consumer.py" \
    "${script_dir}/tests/test_production_scons_phase.py" \
    "${script_dir}/tests/test_scons_option_b_evidence.py" \
    "${script_dir}/tests/test_production_build_contract.py" \
    "${script_dir}/tests/test_production_role_source_projection.py" \
    "${script_dir}/tests/test_capture_production_stack_evidence.py" \
    "${script_dir}/tests/test_check_production_stack_budget.py" \
    "${script_dir}/tests/test_derive_production_stack_contract.py" \
    "${script_dir}/tests/test_migration_authority_working_set_memory.py" \
    "${script_dir}/tests/test_v5_operational_owner_memory.py" \
    "${script_dir}/tests/test_role1_migration_production_integration.py" \
    "${script_dir}/tests/test_platform_lan_inbound_buffer.py" \
    "${script_dir}/tests/test_telemetry_pipeline.py" \
    "${script_dir}/tests/test_platform_time_and_wifi_setup.py" \
    "${script_dir}/tests/test_wifi_setup_stack_buffers.py" \
    "${script_dir}/tests/test_production_temp_root.py" \
    "${script_dir}/tests/test_verify_production_role_pair.py" \
    "${script_dir}/tests/test_verify_production_role_triad.py"
