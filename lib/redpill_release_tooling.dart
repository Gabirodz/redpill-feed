import 'dart:convert';

import 'redpill_canonical_json.dart';
import 'redpill_compose_review.dart';
import 'redpill_feed_manifest.dart';

/// Result of cryptographically authenticating a previous published `feed.json`
/// snapshot as a historical CI baseline (M2).
///
/// Separates historical continuity evidence (monotonic sequence, cumulative
/// revocations, accepted-releases sequence, previous inventory) from current
/// inference authorization: an expired historical baseline sets [isExpired] to
/// `true` and can NEVER grant current inference authority.
final class AuthenticatedHistoricalFeedBaseline {
  const AuthenticatedHistoricalFeedBaseline({
    required this.sequence,
    required this.publishedAt,
    required this.notBefore,
    required this.expiresAt,
    required this.acceptedReleasesSequence,
    required this.digest,
    required this.signerKeyId,
    required this.revocations,
    required this.payloadMap,
    required this.isExpired,
  });

  final int sequence;
  final DateTime publishedAt;
  final DateTime notBefore;
  final DateTime expiresAt;
  final int acceptedReleasesSequence;
  final String digest;
  final String signerKeyId;
  final Set<String> revocations;
  final Map<String, dynamic> payloadMap;
  final bool isExpired;
}

/// Cryptographically authenticates a previous signed `feed.json` envelope
/// against [root] before relying on it for sequence progression, cumulative
/// revocations, or inventory diffing (M2).
///
/// Rejects raw unsigned JSON payloads, invalid signatures, revoked or unknown
/// signers, schema/canonicalization errors, and invalid timestamps.
///
/// When [allowExpiredForContinuity] is `true` (default for CI continuity after
/// an outage), an expired snapshot whose Ed25519 signature and structure are
/// still valid at its own `not_before` timestamp is accepted ONLY as a
/// historical baseline (`isExpired == true`) and never as current authority.
Future<AuthenticatedHistoricalFeedBaseline> authenticatePreviousFeedSnapshot({
  required List<int> envelopeBytes,
  required RedpillRootDocument root,
  required DateTime now,
  bool allowExpiredForContinuity = true,
}) async {
  // Reject raw unsigned payloads immediately — must be a signed envelope.
  final envelope = RedpillSignedEnvelope.parse(envelopeBytes);
  final signers = await envelope.verifyThreshold(
    allowedKeys: root.feedSigners,
    revokedKeyIds: root.revokedKeyIds,
    threshold: 1,
  );
  final payloadSource = utf8.decode(envelope.payloadBytes);
  final payloadMap = decodeRedpillJsonObject(payloadSource);
  if (canonicalJson(payloadMap) != payloadSource) {
    throw const FormatException('baseline-not-canonical');
  }
  final nbRaw = payloadMap['not_before'];
  final expRaw = payloadMap['expires_at'];
  if (nbRaw is! int || expRaw is! int) {
    throw const FormatException('baseline-timestamps');
  }
  final notBefore = DateTime.fromMillisecondsSinceEpoch(
    nbRaw * 1000,
    isUtc: true,
  );
  final expiresAt = DateTime.fromMillisecondsSinceEpoch(
    expRaw * 1000,
    isUtc: true,
  );
  final isExpired = !now.isBefore(expiresAt);
  if (isExpired && !allowExpiredForContinuity) {
    throw const FormatException('baseline-expired');
  }
  final validationTime = isExpired ? notBefore : now;
  final parsed = RedpillFeedDocument.validatePayload(
    envelope.payloadBytes,
    root: root,
    now: validationTime,
    minimumSequence: 1,
    signerKeyId: signers.first,
  );
  return AuthenticatedHistoricalFeedBaseline(
    sequence: parsed.sequence,
    publishedAt: parsed.publishedAt,
    notBefore: parsed.notBefore,
    expiresAt: parsed.expiresAt,
    acceptedReleasesSequence: parsed.acceptedReleasesSequence,
    digest: parsed.digest,
    signerKeyId: parsed.signerKeyId,
    revocations: parsed.revocations,
    payloadMap: payloadMap,
    isExpired: isExpired,
  );
}

/// Validates a candidate `feed.json` payload against:
///   1. Authenticated [root] (`root.json`).
///   2. Independently signed [approval] (`approval.json`, H2/M3).
///   3. Authenticated [previousBaseline] OR explicit [bootstrapInitial] (M2).
///   4. Optional analyzed [composeProfiles] (`compose_sha256` -> profile).
///
/// Throws [FormatException] on any unapproved gateway/model, revoked compose,
/// changed telemetry/compose profile, sequence/timestamp/revocation rollback,
/// equal-sequence conflict, empty inventory regression, or missing baseline.
RedpillFeedDocument verifyCandidateFeedForPublication({
  required List<int> candidatePayloadBytes,
  required RedpillRootDocument root,
  required RedpillDeploymentApprovalDocument approval,
  required DateTime now,
  AuthenticatedHistoricalFeedBaseline? previousBaseline,
  bool bootstrapInitial = false,
  Map<String, RedpillComposeSecurityProfile> composeProfiles = const {},
}) {
  if (previousBaseline == null && !bootstrapInitial) {
    throw const FormatException(
      'Missing authenticated previous feed baseline (use explicit bootstrap only for first publication)',
    );
  }
  if (previousBaseline != null && bootstrapInitial) {
    throw const FormatException(
      'Cannot specify both bootstrapInitial and an existing previous feed baseline',
    );
  }
  if (approval.rootVersion != root.rootVersion ||
      approval.rootDigest != root.digest ||
      approval.allowedGatewayOrigin != root.allowedGatewayOrigin) {
    throw const FormatException('approval-trust-context-mismatch');
  }

  final minSeq = previousBaseline == null
      ? root.minimumFeedSequence
      : (previousBaseline.sequence + 1 > root.minimumFeedSequence
          ? previousBaseline.sequence + 1
          : root.minimumFeedSequence);

  final candidate = RedpillFeedDocument.validatePayload(
    candidatePayloadBytes,
    root: root,
    now: now,
    minimumSequence: minSeq,
    signerKeyId: 'candidate',
  );

  // Enforce monotonic continuity against authenticated previous baseline.
  if (previousBaseline != null) {
    if (candidate.sequence == previousBaseline.sequence &&
        candidate.digest != previousBaseline.digest) {
      throw const FormatException('feed-sequence-conflict');
    }
    if (candidate.publishedAt.isBefore(previousBaseline.publishedAt)) {
      throw const FormatException('feed-timestamp-rollback');
    }
    if (candidate.acceptedReleasesSequence <
        previousBaseline.acceptedReleasesSequence) {
      throw const FormatException('accepted-releases-rollback');
    }
    if (!candidate.revocations.containsAll(previousBaseline.revocations)) {
      throw const FormatException('feed-revocation-stripped');
    }
    final prevModels =
        (previousBaseline.payloadMap['models'] as List?) ?? const [];
    if (prevModels.isNotEmpty && candidate.models.isEmpty) {
      throw const FormatException('feed-empty-inventory-regression');
    }
  } else {
    // Explicit initial bootstrap must start at sequence >= root floor and have
    // a non-empty approved inventory.
    if (candidate.sequence < root.minimumFeedSequence) {
      throw const FormatException('bootstrap-sequence-below-floor');
    }
  }

  // Cumulative revocations from Root and Approval must never be stripped.
  final requiredRevocations = <String>{
    ...root.revokedComposes,
    ...approval.revocations,
    ...?previousBaseline?.revocations,
  };
  if (!candidate.revocations.containsAll(requiredRevocations)) {
    throw const FormatException('feed-missing-cumulative-revocations');
  }

  // Must have at least one approved gateway.
  if (candidate.gateways.isEmpty) {
    throw const FormatException('feed-no-gateways');
  }

  // Every gateway in the candidate feed MUST match an independently approved
  // gateway entry (exact identity, measurements, provenance, telemetry profile)
  // and must not be revoked.
  for (final gw in candidate.gateways) {
    if (requiredRevocations.contains(gw.composeHash)) {
      throw FormatException('candidate-gateway-revoked:${gw.releaseTag}');
    }
    final approvedGw = approval.matchPublishedGateway(gw);
    if (approvedGw == null) {
      throw FormatException(
        'candidate-gateway-unapproved:${gw.releaseTag}:${gw.composeHash}',
      );
    }
    final profile = composeProfiles[gw.composeHash];
    if (profile != null &&
        approvedGw.telemetryProfileSha256 != null &&
        profile.profileSha256 != approvedGw.telemetryProfileSha256) {
      throw FormatException(
        'candidate-gateway-telemetry-mismatch:${gw.releaseTag}',
      );
    }
  }

  // Every model in the candidate feed MUST match an independently approved
  // model entry (exact identity, images, provenance, telemetry profile) and
  // must not be revoked.
  for (final m in candidate.models) {
    if (requiredRevocations.contains(m.composeHash)) {
      throw FormatException(
        'candidate-model-revoked:${m.model}:${m.composeHash}',
      );
    }
    final approvedModel = approval.matchPublishedModel(m);
    if (approvedModel == null) {
      throw FormatException(
        'candidate-model-unapproved:${m.model}:${m.releaseTag}:${m.composeHash}',
      );
    }
    final profile = composeProfiles[m.composeHash];
    if (profile != null &&
        approvedModel.telemetryProfileSha256 != null &&
        profile.profileSha256 != approvedModel.telemetryProfileSha256) {
      throw FormatException(
        'candidate-model-telemetry-mismatch:${m.model}:${m.releaseTag}',
      );
    }
  }

  return candidate;
}

/// Builds a canonical `sanctum.redpill.approval/v1` payload from a reviewed
/// candidate feed payload and its analyzed compose security/telemetry profiles
/// for offline maintainer inspection and signing (H2 / M3).
///
/// This function NEVER signs the payload; offline signing with the independent
/// approval key is always a separate operator step.
List<int> buildIndependentApprovalPayload({
  required RedpillRootDocument root,
  required Map<String, dynamic> candidateFeedMap,
  required int sequence,
  required DateTime now,
  required Duration validity,
  Map<String, RedpillComposeSecurityProfile> composeProfiles = const {},
  Set<String> extraRevocations = const {},
}) {
  if (validity <= Duration.zero || validity > redpillMaxApprovalValidity) {
    throw const FormatException('approval-validity-out-of-range');
  }
  final pub = now.toUtc().millisecondsSinceEpoch ~/ 1000;
  final exp = now.toUtc().add(validity).millisecondsSinceEpoch ~/ 1000;

  final revocations = <String>{
    ...root.revokedComposes,
    ...((candidateFeedMap['revocations'] as List?) ?? const []).cast<String>(),
    ...extraRevocations,
  };

  final approvedGateways = <Map<String, dynamic>>[];
  for (final gw in ((candidateFeedMap['gateways'] as List?) ?? const [])
      .cast<Map<String, dynamic>>()) {
    final composeHash = gw['compose_sha256'] as String;
    if (revocations.contains(composeHash)) continue;
    final profile = composeProfiles[composeHash];
    approvedGateways.add(<String, dynamic>{
      'role': 'gateway',
      'release_tag': gw['release_tag'],
      'origin': gw['origin'],
      'tls_spki_sha256': gw['tls_spki_sha256'],
      'app_id': gw['app_id'],
      'compose_sha256': composeHash,
      'os_image': gw['os_image'],
      'os_image_sha256': gw['os_image_sha256'],
      'production_os': gw['production_os'],
      'mrtd': gw['mrtd'],
      'rtmr0_2': gw['rtmr0_2'],
      'kms_ca_spki': gw['kms_ca_spki'],
      'kms_root_public_key': gw['kms_root_public_key'],
      'vcpus': gw['vcpus'],
      'memory_bytes': gw['memory_bytes'],
      'images': gw['images'],
      'source': gw['source'],
      'repo_commit': gw['repo_commit'],
      'launcher_image': gw['launcher_image'],
      'attestation_workflow': gw['attestation_workflow'],
      'attestation_digest': gw['attestation_digest'],
      'telemetry_policy': (profile?.telemetryPolicy ??
              RedpillTelemetryPolicy.externalLoggingPresent)
          .wireValue,
      if (profile != null) 'telemetry_profile_sha256': profile.profileSha256,
    });
  }

  final approvedModels = <Map<String, dynamic>>[];
  for (final m in ((candidateFeedMap['models'] as List?) ?? const [])
      .cast<Map<String, dynamic>>()) {
    final composeHash = m['compose_sha256'] as String;
    if (revocations.contains(composeHash)) continue;
    final profile = composeProfiles[composeHash];
    approvedModels.add(<String, dynamic>{
      'role': 'model',
      'model': m['model'],
      'workload': m['workload'],
      'release_tag': m['release_tag'],
      'app_id': m['app_id'],
      'compose_sha256': composeHash,
      'os_image': m['os_image'],
      'os_image_sha256': m['os_image_sha256'],
      'production_os': m['production_os'],
      'kms_ca_spki': m['kms_ca_spki'],
      'images': m['images'],
      'source': m['source'],
      'source_commit': m['source_commit'],
      'attestation_workflow': m['attestation_workflow'],
      'attestation_digest': m['attestation_digest'],
      'telemetry_policy': (profile?.telemetryPolicy ??
              RedpillTelemetryPolicy.externalLoggingPresent)
          .wireValue,
      if (profile != null) 'telemetry_profile_sha256': profile.profileSha256,
    });
  }

  final payload = <String, dynamic>{
    'schema': redpillApprovalSchema,
    'sequence': sequence,
    'published_at': pub,
    'not_before': pub,
    'expires_at': exp,
    'trust_context': <String, dynamic>{
      'root_version': root.rootVersion,
      'root_digest': root.digest,
      'allowed_gateway_origin': root.allowedGatewayOrigin,
    },
    'gateways': approvedGateways,
    'models': approvedModels,
    'revocations': revocations.toList()..sort(),
  };

  final canonical = utf8.encode(canonicalJson(payload));
  // Validate structurally before returning.
  RedpillDeploymentApprovalDocument.validatePayload(
    canonical,
    root: root,
    now: now.toUtc(),
    minimumSequence: root.minimumApprovalSequence,
  );
  return canonical;
}

/// Formats a comprehensive Markdown security & telemetry diff report (M3).
void writeSecurityReviewReport({
  required StringBuffer report,
  required RedpillInventoryDiff diff,
  required List<String> approvalBlockers,
}) {
  report.writeln();
  report.writeln('## Security & Telemetry Inventory Diff (M3)');
  if (!diff.hasSecurityChanges &&
      diff.removedGateways.isEmpty &&
      diff.removedModels.isEmpty) {
    report.writeln('- Inventory unchanged vs authenticated previous baseline.');
  }
  if (diff.addedGateways.isNotEmpty) {
    report.writeln('### Added Gateways');
    for (final item in diff.addedGateways) {
      report.writeln('- `$item`');
    }
  }
  if (diff.changedGateways.isNotEmpty) {
    report.writeln('### Changed Gateways');
    for (final item in diff.changedGateways) {
      report.writeln('- `$item`');
    }
  }
  if (diff.removedGateways.isNotEmpty) {
    report.writeln('### Removed Gateways');
    for (final item in diff.removedGateways) {
      report.writeln('- `$item`');
    }
  }
  if (diff.addedModels.isNotEmpty) {
    report.writeln('### Added Models');
    for (final item in diff.addedModels) {
      report.writeln('- `$item`');
    }
  }
  if (diff.changedModels.isNotEmpty) {
    report.writeln('### Changed Models');
    for (final item in diff.changedModels) {
      report.writeln('- `$item`');
    }
  }
  if (diff.removedModels.isNotEmpty) {
    report.writeln('### Removed Models');
    for (final item in diff.removedModels) {
      report.writeln('- `$item`');
    }
  }
  if (diff.telemetryFindings.isNotEmpty) {
    report.writeln();
    report.writeln('### Telemetry & Compose Security Profiles');
    for (final finding in diff.telemetryFindings) {
      report.writeln('- `$finding`');
    }
  }
  if (approvalBlockers.isNotEmpty) {
    report.writeln();
    report.writeln('## Independent Approval Required (Blocked)');
    for (final blocker in approvalBlockers) {
      report.writeln('- **BLOCKED**: $blocker');
    }
  }
}

/// Whether [approval] names exactly this gateway release. It only selects what is
/// looked at. [verifyCandidateFeedForPublication] still compares every field.
bool isApprovedGateway(
  RedpillDeploymentApprovalDocument approval,
  String releaseTag,
  String composeHash,
) =>
    !approval.revocations.contains(composeHash) &&
    approval.gateways.any(
      (gw) => gw.releaseTag == releaseTag && gw.composeHash == composeHash,
    );

/// The same for one model of one deployment.
bool isApprovedModel(
  RedpillDeploymentApprovalDocument approval, {
  required String model,
  required String releaseTag,
  required String appId,
  required String composeHash,
}) =>
    !approval.revocations.contains(composeHash) &&
    approval.models.any(
      (entry) =>
          entry.model == model &&
          entry.releaseTag == releaseTag &&
          entry.appId == appId &&
          entry.composeHash == composeHash,
    );
