import 'dart:convert';

import 'redpill_canonical_json.dart';
import 'redpill_contracts.dart';
import 'redpill_release_manifest.dart';

List<int> redpillHexBytes(Object? text, int count) {
  if (!redpillHex(text, count * 2)) {
    throw const SecurityFailure('evidence_hex');
  }
  final value = text as String;
  return List.generate(
    count,
    (index) => int.parse(value.substring(index * 2, index * 2 + 2), radix: 16),
    growable: false,
  );
}

/// Applies only to a VM config and event payload already checked against the
/// quoted measurements. The caller obtains both from the dstack verifier.
void requireRedpillGpuCoverage({
  required Map<String, dynamic> vmConfig,
  required Map<String, String> bootEvents,
  required int measuredGpuCount,
}) {
  final nvswitches = vmConfig['num_nvswitches'] ?? 0;
  final bootGpu = bootEvents['gpu-attestation'];
  if (measuredGpuCount <= 0 ||
      vmConfig['num_gpus'] is! int ||
      vmConfig['num_gpus'] != measuredGpuCount ||
      vmConfig['hotplug_off'] != true ||
      nvswitches is! int ||
      nvswitches != 0 ||
      bootGpu == null) {
    throw const SecurityFailure('session_accelerators');
  }
  try {
    final gpu = decodeRedpillJsonObject(
      utf8.decode(redpillHexBytes(bootGpu, bootGpu.length ~/ 2)),
    );
    if (gpu['version'] == 3 &&
        gpu['provider'] == 'nvidia' &&
        gpu['devices'] is int &&
        gpu['devices'] == measuredGpuCount &&
        gpu['cc_mode'] == 'on' &&
        gpu['secboot'] == true &&
        gpu['devtools'] == false &&
        gpu['dbgstat'] == 'disabled' &&
        redpillHex(gpu['evidence_sha256'], 64)) {
      return;
    }
  } catch (_) {
    // Decode errors and malformed payloads have the same public failure.
  }
  throw const SecurityFailure('session_accelerators');
}
