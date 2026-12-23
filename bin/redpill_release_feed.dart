import 'dart:convert';
import 'dart:io';

import 'package:redpill_feed/redpill_canonical_json.dart';
import 'package:redpill_feed/redpill_compose_review.dart';
import 'package:redpill_feed/redpill_feed_manifest.dart';
import 'package:redpill_feed/redpill_feed_trust.dart';
import 'package:redpill_feed/redpill_release_manifest.dart';
import 'package:redpill_feed/redpill_release_tooling.dart';

const _usage = '''
Sanctum RedPill authenticated release-feed tooling

Commands:
  init-root --root-key-id ID --root-pub PEM --feed-key-id ID --feed-pub PEM
            [--approval-key-id ID --approval-pub PEM]
            [--reviewed-key-id ID --reviewed-pub PEM] [--version N]
            [--validity-days N] --out ROOT_PAYLOAD.json

  init-approval --root ROOT.json --candidate-payload FEED_PAYLOAD.json
                [--compose-dir DIR] [--sequence N] [--validity-days 30]
                --out APPROVAL_PAYLOAD.json

  sign-envelope --payload PAYLOAD.json --key-id ID --priv-key PEM --out ENV.json
                [--append-to EXISTING_ENV.json] [--allow-ci-key]

  verify-root --envelope ROOT.json [--previous OLD_ROOT.json]

  verify-approval --envelope APPROVAL.json --root ROOT.json

  verify-feed --envelope FEED.json --root ROOT.json --approval APPROVAL.json

  verify-candidate --candidate-payload FEED_PAYLOAD.json --root ROOT.json
                   --approval APPROVAL.json
                   (--previous-feed OLD_FEED.json | --bootstrap-initial)

  embed-bootstrap --root ROOT.json [--feed FEED.json] --out TRUST.dart

  ingest --root ROOT.json --out-payload FEED_PAYLOAD.json --out-report REPORT.md
         [--approval APPROVAL.json] [--compose-out-dir DIR]
         (--previous-feed OLD_FEED.json | --bootstrap-initial)
         [--sequence N] [--validity-days 7] [--skip-gh-attestation]
         [--candidate-only]
''';

Future<void> main(List<String> args) async {
  if (args.isEmpty) {
    stderr.write(_usage);
    exitCode = 1;
    return;
  }
  final command = args.first;
  final flags = _parseFlags(args.skip(1).toList());
  try {
    switch (command) {
      case 'init-root':
        await _initRoot(flags);
      case 'init-approval':
        await _initApproval(flags);
      case 'sign-envelope':
        await _signEnvelope(flags);
      case 'verify-root':
        await _verifyRoot(flags);
      case 'verify-approval':
        await _verifyApproval(flags);
      case 'verify-feed':
        await _verifyFeed(flags);
      case 'verify-candidate':
        await _verifyCandidate(flags);
      case 'embed-bootstrap':
        await _embedBootstrap(flags);
      case 'ingest':
        await _ingest(flags);
      default:
        stderr.write(_usage);
        exitCode = 1;
    }
  } on _ReviewRequiredException catch (e) {
    stderr.writeln('REVIEW REQUIRED: ${e.reason}');
    exitCode = 2;
  } catch (e) {
    stderr.writeln('ERROR: $e');
    exitCode = 1;
  }
}

final class _ReviewRequiredException implements Exception {
  const _ReviewRequiredException(this.reason);
  final String reason;
}

Map<String, String> _parseFlags(List<String> args) {
  final out = <String, String>{};
  for (var i = 0; i < args.length; i++) {
    final arg = args[i];
    if (!arg.startsWith('--')) continue;
    final key = arg.substring(2);
    if (i + 1 < args.length && !args[i + 1].startsWith('--')) {
      out[key] = args[++i];
    } else {
      out[key] = 'true';
    }
  }
  return out;
}

String _req(Map<String, String> flags, String key) {
  final v = flags[key];
  if (v == null || v.isEmpty) throw FormatException('Missing --$key');
  return v;
}

Future<void> _initRoot(Map<String, String> flags) async {
  final rootKeyId = _req(flags, 'root-key-id');
  final rootPubHex = await _readEd25519PubHex(_req(flags, 'root-pub'));
  final feedKeyId = _req(flags, 'feed-key-id');
  final feedPubHex = await _readEd25519PubHex(_req(flags, 'feed-pub'));
  final version = int.parse(flags['version'] ?? '1');
  final validityDays = int.parse(flags['validity-days'] ?? '365');
  final outPath = _req(flags, 'out');

  final reviewedSigners = <Map<String, String>>[];
  if (flags.containsKey('reviewed-pub')) {
    final revId = _req(flags, 'reviewed-key-id');
    final revHex = await _readEd25519PubHex(_req(flags, 'reviewed-pub'));
    reviewedSigners.add({'key_id': revId, 'public_key': revHex});
  }
  final approvalSigners = <Map<String, String>>[];
  if (flags.containsKey('approval-pub')) {
    final appId = _req(flags, 'approval-key-id');
    final appHex = await _readEd25519PubHex(_req(flags, 'approval-pub'));
    approvalSigners.add({'key_id': appId, 'public_key': appHex});
  }

  final now = DateTime.now().toUtc();
  final notBefore = now.millisecondsSinceEpoch ~/ 1000;
  final expiresAt =
      now.add(Duration(days: validityDays)).millisecondsSinceEpoch ~/ 1000;

  final payload = <String, dynamic>{
    'schema': redpillRootSchema,
    'root_version': version,
    'not_before': notBefore,
    'expires_at': expiresAt,
    'threshold': 1,
    'root_keys': [
      {'key_id': rootKeyId, 'public_key': rootPubHex},
    ],
    'reviewed_signers': reviewedSigners,
    if (approvalSigners.isNotEmpty) 'approval_signers': approvalSigners,
    if (approvalSigners.isNotEmpty) 'approval_threshold': 1,
    if (approvalSigners.isNotEmpty) 'minimum_approval_sequence': 1,
    'feed_signers': [
      {'key_id': feedKeyId, 'public_key': feedPubHex},
    ],
    'revoked_key_ids': <String>[],
    'minimum_reviewed_sequence': 1,
    'minimum_feed_sequence': 1,
    'minimum_client_protocol': redpillSupportedClientProtocol,
    'approved_os_images': [
      {
        'name': redpillReferenceDstack067OsImage,
        'os_image_sha256': redpillReferenceDstack067OsHash,
        'production_os': true,
      },
    ],
    'approved_kms_ca_spkis': [
      redpillReferencePhalaFastEthKmsCaSpki,
    ],
    'approved_kms_root_keys': [
      redpillReferencePhalaFastEthKmsRootKey,
    ],
    'allowed_gateway_origin': redpillGatewayOrigin,
    'allowed_model_origin_suffixes': ['.phala.com'],
    'revoked_composes': <String>[],
  };

  final canonical = canonicalJson(payload);
  final bytes = utf8.encode(canonical);
  RedpillRootDocument.validatePayload(
    bytes,
    now: now,
    minimumRootVersion: 1,
  );
  File(outPath).writeAsBytesSync(bytes, flush: true);
  stdout.writeln('Wrote canonical root payload v$version to $outPath');
}

Future<void> _signEnvelope(Map<String, String> flags) async {
  final payloadPath = _req(flags, 'payload');
  final keyId = _req(flags, 'key-id');
  final privPath = _req(flags, 'priv-key');
  final outPath = _req(flags, 'out');
  final allowCiKey = flags['allow-ci-key'] == 'true';

  final repoRoot =
      File.fromUri(Platform.script).parent.parent.resolveSymbolicLinksSync();
  final resolvedKey = File(privPath).resolveSymbolicLinksSync();
  if (!allowCiKey &&
      (resolvedKey == repoRoot ||
          resolvedKey.startsWith('$repoRoot${Platform.pathSeparator}'))) {
    throw const FormatException(
      'Private signing key must live outside the repository tree.',
    );
  }

  final payloadBytes = File(payloadPath).readAsBytesSync();
  final sigBytes = await _signEd25519(payloadBytes, resolvedKey);
  final sigB64 = base64Encode(sigBytes);
  final payloadB64 = base64Encode(payloadBytes);

  final signatures = <Map<String, String>>[];
  if (flags.containsKey('append-to')) {
    final existing = decodeRedpillJsonObject(
      File(flags['append-to']!).readAsStringSync(),
    );
    if (existing['payload'] != payloadB64) {
      throw const FormatException('Existing envelope payload does not match.');
    }
    for (final s
        in (existing['signatures'] as List).cast<Map<String, dynamic>>()) {
      signatures.add({
        'key_id': s['key_id'] as String,
        'sig': s['sig'] as String,
      });
    }
  }
  signatures.removeWhere((s) => s['key_id'] == keyId);
  signatures.add({'key_id': keyId, 'sig': sigB64});

  final envelope = canonicalJson({
    'schema': redpillEnvelopeSchema,
    'payload': payloadB64,
    'signatures': signatures,
  });
  File(outPath).writeAsStringSync(envelope, flush: true);
  stdout.writeln('Signed envelope with key_id=$keyId -> $outPath');
}

Future<void> _verifyRoot(Map<String, String> flags) async {
  final envBytes = File(_req(flags, 'envelope')).readAsBytesSync();
  final now = DateTime.now().toUtc();
  final RedpillRootDocument verified;
  if (flags.containsKey('previous')) {
    final prevBytes = File(flags['previous']!).readAsBytesSync();
    final prev = await RedpillRootDocument.verifyBootstrap(
      envelopeBytes: prevBytes,
      now: now,
      minimumRootVersion: 1,
    );
    verified = await RedpillRootDocument.verifyUpdate(
      envelopeBytes: envBytes,
      previous: prev,
      now: now,
    );
  } else {
    verified = await RedpillRootDocument.verifyBootstrap(
      envelopeBytes: envBytes,
      now: now,
      minimumRootVersion: 1,
    );
  }
  stdout.writeln(
    'Verified Root v${verified.rootVersion} (digest=${verified.digest}, '
    'feedSigners=${verified.feedSigners.keys.toList()}, '
    'expiresAt=${verified.expiresAt.toIso8601String()})',
  );
}

Future<void> _initApproval(Map<String, String> flags) async {
  final rootBytes = File(_req(flags, 'root')).readAsBytesSync();
  final candidateBytes =
      File(_req(flags, 'candidate-payload')).readAsBytesSync();
  final outPath = _req(flags, 'out');
  final sequence = int.parse(flags['sequence'] ?? '1');
  final validityDays = int.parse(flags['validity-days'] ?? '30');
  final now = DateTime.now().toUtc();
  final root = await RedpillRootDocument.verifyBootstrap(
    envelopeBytes: rootBytes,
    now: now,
    minimumRootVersion: 1,
  );
  final candidateMap = decodeRedpillJsonObject(utf8.decode(candidateBytes));
  final profiles = <String, RedpillComposeSecurityProfile>{};
  if (flags.containsKey('compose-dir')) {
    final dir = Directory(flags['compose-dir']!);
    if (dir.existsSync()) {
      for (final entity in dir.listSync().whereType<File>()) {
        if (!entity.path.endsWith('.json')) continue;
        final profile =
            RedpillComposeSecurityProfile.analyze(entity.readAsStringSync());
        profiles[profile.composeSha256] = profile;
      }
    }
  }
  final payloadBytes = buildIndependentApprovalPayload(
    root: root,
    candidateFeedMap: candidateMap,
    sequence: sequence,
    now: now,
    validity: Duration(days: validityDays),
    composeProfiles: profiles,
  );
  File(outPath).writeAsBytesSync(payloadBytes, flush: true);
  stdout.writeln(
    'Wrote canonical independent approval payload seq=$sequence '
    '(root v${root.rootVersion}, profiles=${profiles.length}) -> $outPath',
  );
}

Future<void> _verifyApproval(Map<String, String> flags) async {
  final rootBytes = File(_req(flags, 'root')).readAsBytesSync();
  final approvalBytes = File(_req(flags, 'envelope')).readAsBytesSync();
  final now = DateTime.now().toUtc();
  final root = await RedpillRootDocument.verifyBootstrap(
    envelopeBytes: rootBytes,
    now: now,
    minimumRootVersion: 1,
  );
  final approval = await RedpillDeploymentApprovalDocument.verify(
    envelopeBytes: approvalBytes,
    root: root,
    now: now,
    minimumSequence: root.minimumApprovalSequence,
  );
  stdout.writeln(
    'Verified Independent Approval seq=${approval.sequence} '
    'signers=${approval.signerKeyIds.toList()} '
    'gateways=${approval.gateways.length} models=${approval.models.length} '
    'revocations=${approval.revocations.length} '
    'expiresAt=${approval.expiresAt.toIso8601String()}',
  );
}

Future<void> _verifyFeed(Map<String, String> flags) async {
  final rootBytes = File(_req(flags, 'root')).readAsBytesSync();
  final approvalBytes = File(_req(flags, 'approval')).readAsBytesSync();
  final feedBytes = File(_req(flags, 'envelope')).readAsBytesSync();
  final now = DateTime.now().toUtc();
  final root = await RedpillRootDocument.verifyBootstrap(
    envelopeBytes: rootBytes,
    now: now,
    minimumRootVersion: 1,
  );
  final approval = await RedpillDeploymentApprovalDocument.verify(
    envelopeBytes: approvalBytes,
    root: root,
    now: now,
    minimumSequence: root.minimumApprovalSequence,
  );
  final feed = await RedpillFeedDocument.verify(
    envelopeBytes: feedBytes,
    root: root,
    now: now,
    minimumSequence: root.minimumFeedSequence,
  );
  final envelope = RedpillSignedEnvelope.parse(feedBytes);
  verifyCandidateFeedForPublication(
    candidatePayloadBytes: envelope.payloadBytes,
    root: root,
    approval: approval,
    now: now,
    bootstrapInitial: true,
  );
  stdout.writeln(
    'Verified Feed seq=${feed.sequence} signer=${feed.signerKeyId} '
    'approvedBy=seq:${approval.sequence} '
    'gateways=${feed.gateways.length} models=${feed.models.length} '
    'revocations=${feed.revocations.length} '
    'expiresAt=${feed.expiresAt.toIso8601String()}',
  );
}

Future<void> _verifyCandidate(Map<String, String> flags) async {
  final rootBytes = File(_req(flags, 'root')).readAsBytesSync();
  final approvalBytes = File(_req(flags, 'approval')).readAsBytesSync();
  final candidateBytes =
      File(_req(flags, 'candidate-payload')).readAsBytesSync();
  final bootstrapInitial = flags['bootstrap-initial'] == 'true';
  final now = DateTime.now().toUtc();
  final root = await RedpillRootDocument.verifyBootstrap(
    envelopeBytes: rootBytes,
    now: now,
    minimumRootVersion: 1,
  );
  final approval = await RedpillDeploymentApprovalDocument.verify(
    envelopeBytes: approvalBytes,
    root: root,
    now: now,
    minimumSequence: root.minimumApprovalSequence,
  );
  AuthenticatedHistoricalFeedBaseline? baseline;
  if (flags.containsKey('previous-feed')) {
    baseline = await authenticatePreviousFeedSnapshot(
      envelopeBytes: File(flags['previous-feed']!).readAsBytesSync(),
      root: root,
      now: now,
    );
  }
  final verified = verifyCandidateFeedForPublication(
    candidatePayloadBytes: candidateBytes,
    root: root,
    approval: approval,
    now: now,
    previousBaseline: baseline,
    bootstrapInitial: bootstrapInitial,
  );
  stdout.writeln(
    'Verified Candidate Feed seq=${verified.sequence} '
    'gateways=${verified.gateways.length} models=${verified.models.length} '
    'against Approval seq=${approval.sequence}',
  );
}

Future<void> _embedBootstrap(Map<String, String> flags) async {
  final rootBytes = File(_req(flags, 'root')).readAsBytesSync();
  final now = DateTime.now().toUtc();
  final root = await RedpillRootDocument.verifyBootstrap(
    envelopeBytes: rootBytes,
    now: now,
    minimumRootVersion: 1,
  );
  String feedJson = '';
  int minFeedSeq = root.minimumFeedSequence;
  if (flags.containsKey('feed')) {
    final feedBytes = File(flags['feed']!).readAsBytesSync();
    final feed = await RedpillFeedDocument.verify(
      envelopeBytes: feedBytes,
      root: root,
      now: now,
      minimumSequence: root.minimumFeedSequence,
    );
    feedJson = utf8.decode(feedBytes);
    if (feed.sequence > minFeedSeq) minFeedSeq = feed.sequence;
  }
  final rootJson = utf8.decode(rootBytes);
  final out = _req(flags, 'out');
  final dart = '''
// Generated by tool/redpill_release_feed.dart embed-bootstrap.
// Public bootstrap trust anchors for Sanctum's authenticated RedPill feed.
const redpillFeedBaseUrl = '$redpillFeedBaseUrl';
const redpillSupportedClientProtocol = $redpillSupportedClientProtocol;
const redpillFeedMinimumRootVersion = ${root.rootVersion};
const redpillFeedMinimumSequence = $minFeedSeq;
const redpillFeedBootstrapRootEnvelopeJson = ${jsonEncode(rootJson)};
const redpillFeedBootstrapFeedEnvelopeJson = ${jsonEncode(feedJson)};
const redpillReferenceDstack067OsImage = '$redpillReferenceDstack067OsImage';
const redpillReferenceDstack067OsHash = '$redpillReferenceDstack067OsHash';
const redpillReferencePhalaFastEthKmsCaSpki =
    '$redpillReferencePhalaFastEthKmsCaSpki';
const redpillReferencePhalaFastEthKmsRootKey =
    '$redpillReferencePhalaFastEthKmsRootKey';
''';
  File(out).writeAsStringSync(dart, flush: true);
  stdout.writeln(
    'Embedded bootstrap trust (root v${root.rootVersion}, minFeedSeq=$minFeedSeq) -> $out',
  );
}

Future<void> _ingest(Map<String, String> flags) async {
  final outPayload = _req(flags, 'out-payload');
  final outReport = _req(flags, 'out-report');
  final skipGh = flags['skip-gh-attestation'] == 'true';
  final candidateOnly = flags['candidate-only'] == 'true';
  final bootstrapInitial = flags['bootstrap-initial'] == 'true';
  final composeOutDir = flags['compose-out-dir'];
  final validityDays = int.parse(flags['validity-days'] ?? '7');
  if (validityDays < 1 || validityDays > 14) {
    throw const FormatException('validity-days must be between 1 and 14');
  }

  final now = DateTime.now().toUtc();
  final root = await RedpillRootDocument.verifyBootstrap(
    envelopeBytes: File(_req(flags, 'root')).readAsBytesSync(),
    now: now,
    minimumRootVersion: 1,
  );
  final approvedOsHashes = root.approvedOsImages.keys.toSet();
  final approvedOsNames = {
    for (final e in root.approvedOsImages.entries) e.key: e.value.name,
  };
  final approvedKmsCa = root.approvedKmsCaSpkis;
  final approvedKmsRoot = root.approvedKmsRootKeys;

  // M2: Authenticate previous published feed cryptographically against Root.
  // Reject unsigned raw payloads and fail closed if baseline is missing unless
  // explicit initial bootstrap is requested.
  AuthenticatedHistoricalFeedBaseline? previousBaseline;
  if (flags.containsKey('previous-feed')) {
    if (bootstrapInitial) {
      throw const FormatException(
        'Cannot combine --previous-feed and --bootstrap-initial',
      );
    }
    previousBaseline = await authenticatePreviousFeedSnapshot(
      envelopeBytes: File(flags['previous-feed']!).readAsBytesSync(),
      root: root,
      now: now,
    );
  } else if (!bootstrapInitial) {
    throw const FormatException(
      'Missing --previous-feed (fail closed; pass --bootstrap-initial only for authorized initial publication)',
    );
  }

  // H2: Load & verify independent offline deployment approval (required for
  // any publishable feed; omitted only in --candidate-only audit mode).
  RedpillDeploymentApprovalDocument? independentApproval;
  if (flags.containsKey('approval')) {
    independentApproval = await RedpillDeploymentApprovalDocument.verify(
      envelopeBytes: File(flags['approval']!).readAsBytesSync(),
      root: root,
      now: now,
      minimumSequence: root.minimumApprovalSequence,
    );
  } else if (!candidateOnly) {
    throw const FormatException(
      'Missing --approval (independent offline deployment approval is required for publication)',
    );
  }

  // What is published is only what was approved. Everything else is left out and
  // named in the report. The audit for a new approval looks at all of it.
  final onlyApproved = candidateOnly ? null : independentApproval;
  final leftOut = <String>{};
  final previousFeed = previousBaseline?.payloadMap;
  final nextSeq = int.tryParse(flags['sequence'] ?? '') ??
      ((previousBaseline?.sequence ?? 0) + 1);
  if (previousBaseline != null && nextSeq <= previousBaseline.sequence) {
    throw const FormatException('sequence must strictly exceed previous feed');
  }
  final cumulativeRevocations = <String>{
    ...?previousBaseline?.revocations,
    ...root.revokedComposes,
    ...?independentApproval?.revocations,
  };

  final report = StringBuffer()
    ..writeln('# RedPill Release Feed Ingestion Report')
    ..writeln()
    ..writeln('- Generated at (UTC): `${now.toIso8601String()}`')
    ..writeln('- Feed sequence: `$nextSeq`')
    ..writeln('- Root version: `${root.rootVersion}` (`sha256:${root.digest}`)')
    ..writeln(
      '- Baseline mode: '
      '`${previousBaseline != null ? 'authenticated previous feed seq=${previousBaseline.sequence} (expired=${previousBaseline.isExpired})' : 'explicit initial bootstrap'}`',
    )
    ..writeln(
      '- Independent approval: '
      '`${independentApproval != null ? 'seq=${independentApproval.sequence} (signers=${independentApproval.signerKeyIds.join(',')})' : 'NONE (candidate-only mode)'}`',
    )
    ..writeln(
      '- Sigstore verification mode: '
      '`${skipGh ? 'API_BUNDLE_AUDIT_ONLY (gh attestation verify skipped — DO NOT SIGN FOR PRODUCTION)' : 'gh attestation verify (--deny-self-hosted-runners)'}`',
    )
    ..writeln();

  final reviewWarnings = <String>[];
  final composeProfiles = <String, RedpillComposeSecurityProfile>{};
  if (composeOutDir != null) {
    Directory(composeOutDir).createSync(recursive: true);
  }
  final client = HttpClient()..userAgent = 'sanctum-release-ingestor/2.0';
  final tempDir = Directory.systemTemp.createTempSync('sanctum-ingest-');
  try {
    // ------------------------------------------------------------------
    // 1. Discover & verify gateway-stable-* releases on approved OS/KMS
    // ------------------------------------------------------------------
    final gwReleases = await _gatewayReleases(client, onlyApproved, leftOut);
    final gateways = <Map<String, dynamic>>[];

    for (final rel in gwReleases) {
      final tag = rel['tag_name'] as String? ?? '';
      if (!tag.startsWith('gateway-stable-')) continue;
      final assets = (rel['assets'] as List).cast<Map<String, dynamic>>();
      final measAsset = assets.cast<Map<String, dynamic>?>().firstWhere(
            (a) => a?['name'] == 'measurements.json',
            orElse: () => null,
          );
      final composeAsset = assets.cast<Map<String, dynamic>?>().firstWhere(
            (a) => a?['name'] == 'app_compose.json',
            orElse: () => null,
          );
      if (measAsset == null || composeAsset == null) continue;

      final measBytes = await _httpGetBytes(
        client,
        Uri.parse(measAsset['browser_download_url'] as String),
      );
      final composeBytes = await _httpGetBytes(
        client,
        Uri.parse(composeAsset['browser_download_url'] as String),
      );
      final meas = decodeRedpillJsonObject(utf8.decode(measBytes));
      final os = meas['os'] as Map<String, dynamic>;
      final osHash = os['image_hash'] as String;
      final kms = meas['kms'] as Map<String, dynamic>;
      final kmsCa = kms['ca_public_key'] as String;
      final kmsRoot = kms['k256_public_key'] as String;

      if (!approvedOsHashes.contains(osHash)) {
        report.writeln(
          '- Skipped gateway `$tag`: OS `${os['image']}` (`$osHash`) not in approved Root OS list.',
        );
        continue;
      }
      if (!approvedKmsCa.contains(kmsCa) ||
          !approvedKmsRoot.contains(kmsRoot)) {
        reviewWarnings.add(
          'Gateway `$tag` uses unapproved KMS identity (ca=$kmsCa).',
        );
        continue;
      }

      final workflowId =
          'https://github.com/Dstack-TEE/private-ai-gateway/.github/workflows/gateway-release.yml@refs/tags/$tag';
      final measDigest = redpillSha256(measBytes);
      final composeDigest = redpillSha256(composeBytes);
      const gwPredicateType =
          'https://github.com/Dstack-TEE/private-ai-gateway/gateway-measurements/v2';
      await _verifyArtifactAttestation(
        client: client,
        tempDir: tempDir,
        repo: 'Dstack-TEE/private-ai-gateway',
        filename: '$tag-measurements.json',
        bytes: measBytes,
        sha256Hex: measDigest,
        expectedWorkflowUri: workflowId,
        predicateType: gwPredicateType,
        skipGh: skipGh,
      );
      await _verifyArtifactAttestation(
        client: client,
        tempDir: tempDir,
        repo: 'Dstack-TEE/private-ai-gateway',
        filename: '$tag-app_compose.json',
        bytes: composeBytes,
        sha256Hex: composeDigest,
        expectedWorkflowUri: workflowId,
        predicateType: gwPredicateType,
        skipGh: skipGh,
      );

      final app = meas['app'] as Map<String, dynamic>;
      if (app['compose_hash'] != composeDigest) {
        throw FormatException('Gateway $tag compose_hash mismatch');
      }
      if (onlyApproved != null &&
          !isApprovedGateway(onlyApproved, tag, composeDigest)) {
        // Its tag was approved, so the files behind it were exchanged.
        throw FormatException('Gateway $tag is not what was approved');
      }
      if (cumulativeRevocations.contains(composeDigest)) {
        report.writeln('- Skipped revoked gateway `$tag` (`$composeDigest`).');
        continue;
      }
      final composeStr = utf8.decode(composeBytes);
      // M3: Analyze full gateway compose & telemetry profile deterministically.
      final gwProfile = RedpillComposeSecurityProfile.analyze(composeStr);
      composeProfiles[composeDigest] = gwProfile;
      if (composeOutDir != null) {
        File('$composeOutDir/$composeDigest.json')
            .writeAsBytesSync(composeBytes, flush: true);
      }
      final images = gwProfile.images.toList()..sort();
      final tls = meas['tls'] as Map<String, dynamic>;
      final spki = tls['api.redpill.ai'] as String?;
      if (spki == null) continue;

      final entry = <String, dynamic>{
        'id': 'gw-$tag',
        'release_tag': tag,
        'origin': redpillGatewayOrigin,
        'tls_spki_sha256': spki,
        'app_id': app['app_id'],
        'compose_sha256': composeDigest,
        'os_image': approvedOsNames[osHash]!,
        'os_image_sha256': osHash,
        'production_os': true,
        'mrtd': os['mrtd'],
        'rtmr0_2': [os['rtmr0'], os['rtmr1'], os['rtmr2']],
        'kms_ca_spki': kmsCa,
        'kms_root_public_key': kmsRoot,
        'vcpus': os['vcpus'],
        'memory_bytes': os['memory_bytes'],
        'images': images,
        'source':
            'https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/$tag',
        'repo_commit': app['repo_commit'],
        'launcher_image': app['launcher_image'],
        'attestation_workflow': workflowId,
        'attestation_digest': measDigest,
      };
      gateways.add(entry);
      // Include latest compatible stable gateway (and any concurrent active
      // stable gateways on approved OS).
      if (gateways.length >= 2) break;
    }

    // ------------------------------------------------------------------
    // 2. Fetch & verify Phala confidential-models accepted-releases.json
    // ------------------------------------------------------------------
    final arBytes = await _httpGetBytes(
      client,
      Uri.parse(
        'https://raw.githubusercontent.com/Phala-Network/confidential-models/main/accepted-releases.json',
      ),
    );
    final arDigest = redpillSha256(arBytes);
    await _verifyArtifactAttestation(
      client: client,
      tempDir: tempDir,
      repo: 'Phala-Network/confidential-models',
      filename: 'accepted-releases.json',
      bytes: arBytes,
      sha256Hex: arDigest,
      expectedWorkflowUri:
          'https://github.com/Phala-Network/confidential-models/.github/workflows/accepted-releases.yml@refs/heads/main',
      skipGh: skipGh,
    );
    final acceptedReleases = decodeRedpillJsonObject(utf8.decode(arBytes));
    final acceptedSeq = acceptedReleases['sequence'] as int;
    final workloads = acceptedReleases['workloads'] as Map<String, dynamic>;

    report.writeln('## Upstream Sources Verified');
    report.writeln(
        '- Accepted releases sequence: `$acceptedSeq` (`sha256:$arDigest`)');
    report.writeln('- Gateways admitted: `${gateways.length}`');
    report.writeln();

    final models = <Map<String, dynamic>>[];
    final skippedModels = <String>[];
    final maxPerWorkload = int.parse(flags['recent-per-workload'] ?? '1');

    for (final wEntry in workloads.entries) {
      final workloadName = wEntry.key;
      final workload = wEntry.value as Map<String, dynamic>;
      final workloadModels = (workload['models'] as List).cast<String>();
      final releases =
          (workload['releases'] as List).cast<Map<String, dynamic>>();

      // Ingest the latest N releases per workload using direct GitHub release
      // asset URLs (avoids redundant REST API calls).
      final newest = releases.length > maxPerWorkload
          ? releases.sublist(releases.length - maxPerWorkload)
          : releases;
      // An approved release stays, however many newer ones there are.
      final recentReleases = onlyApproved == null ? newest : releases;

      for (final relRef in recentReleases) {
        final relTag = relRef['release'] as String;
        final encodedTag = Uri.encodeComponent(relTag);
        final apps = (relRef['apps'] as List).cast<Map<String, dynamic>>();
        bool approved(Map<String, dynamic> app) =>
            onlyApproved == null ||
            workloadModels.any((model) => isApprovedModel(
                  onlyApproved,
                  model: model,
                  releaseTag: relTag,
                  appId: app['app_id'] as String,
                  composeHash: app['compose_hash'] as String,
                ));
        final wanted = apps.where(approved).toList();
        if (wanted.length < apps.length && newest.contains(relRef)) {
          leftOut.add('$relTag: ${apps.length - wanted.length} of '
              '${apps.length} deployments are not approved');
        }
        if (wanted.isEmpty) continue;
        final List<int> measBytes;
        try {
          measBytes = await _httpGetBytes(
            client,
            Uri.parse(
              'https://github.com/Phala-Network/confidential-models/releases/download/$encodedTag/measurements.json',
            ),
          );
        } catch (_) {
          skippedModels.add('$relTag: missing measurements.json');
          continue;
        }
        final measDigest = redpillSha256(measBytes);
        final workflowId =
            'https://github.com/Phala-Network/confidential-models/.github/workflows/release-publish.yml@refs/tags/$relTag';
        await _verifyArtifactAttestation(
          client: client,
          tempDir: tempDir,
          repo: 'Phala-Network/confidential-models',
          filename: '${relTag.replaceAll('/', '_')}-measurements.json',
          bytes: measBytes,
          sha256Hex: measDigest,
          expectedWorkflowUri: workflowId,
          skipGh: skipGh,
        );
        final meas = decodeRedpillJsonObject(utf8.decode(measBytes));
        final os = meas['os'] as Map<String, dynamic>;
        final osHash = os['os_image_hash'] as String;
        if (!approvedOsHashes.contains(osHash)) {
          skippedModels.add('$relTag: unapproved OS $osHash');
          continue;
        }
        final sourceCommit = meas['source_commit'] as String;

        for (final appRef in wanted) {
          final appId = appRef['app_id'] as String;
          final expectedCompose = appRef['compose_hash'] as String;
          if (cumulativeRevocations.contains(expectedCompose)) {
            skippedModels.add('$relTag ($appId): revoked compose');
            continue;
          }
          final composeName = 'app-compose.$appId.json';
          final List<int> composeBytes;
          try {
            composeBytes = await _httpGetBytes(
              client,
              Uri.parse(
                'https://github.com/Phala-Network/confidential-models/releases/download/$encodedTag/$composeName',
              ),
            );
          } catch (_) {
            skippedModels.add('$relTag ($appId): missing $composeName');
            continue;
          }
          final actualCompose = redpillSha256(composeBytes);
          if (actualCompose != expectedCompose) {
            throw FormatException(
              'Compose hash mismatch for $relTag app $appId',
            );
          }
          await _verifyArtifactAttestation(
            client: client,
            tempDir: tempDir,
            repo: 'Phala-Network/confidential-models',
            filename: '${relTag.replaceAll('/', '_')}-$composeName',
            bytes: composeBytes,
            sha256Hex: actualCompose,
            expectedWorkflowUri: workflowId,
            skipGh: skipGh,
          );
          final composeStr = utf8.decode(composeBytes);
          final composeObj = decodeRedpillJsonObject(composeStr);
          final kmsCa = composeObj['key_provider_id'] as String?;
          if (kmsCa == null || !approvedKmsCa.contains(kmsCa)) {
            skippedModels.add('$relTag ($appId): unapproved KMS CA');
            continue;
          }
          final List<String> images;
          try {
            final modelProfile =
                RedpillComposeSecurityProfile.analyze(composeStr);
            composeProfiles[actualCompose] = modelProfile;
            if (composeOutDir != null) {
              File('$composeOutDir/$actualCompose.json')
                  .writeAsBytesSync(composeBytes, flush: true);
            }
            images = modelProfile.images.toList()..sort();
          } catch (_) {
            skippedModels.add('$relTag ($appId): mutable or invalid compose');
            continue;
          }

          for (final modelId in workloadModels) {
            if (!redpillValidModelId(modelId)) continue;
            if (onlyApproved != null &&
                !isApprovedModel(
                  onlyApproved,
                  model: modelId,
                  releaseTag: relTag,
                  appId: appId,
                  composeHash: actualCompose,
                )) {
              leftOut.add('$relTag: the model $modelId is not approved');
              continue;
            }
            final safeModel =
                modelId.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '-');
            final id =
                '$safeModel-${relTag.replaceAll('/', '-')}-${appId.substring(0, 8)}';
            models.add({
              'id': id.length > 128 ? id.substring(0, 128) : id,
              'model': modelId,
              'workload': workloadName,
              'release_tag': relTag,
              'app_id': appId,
              'compose_sha256': actualCompose,
              'os_image': approvedOsNames[osHash]!,
              'os_image_sha256': osHash,
              'production_os': true,
              'kms_ca_spki': kmsCa,
              'images': images,
              'source':
                  'https://github.com/Phala-Network/confidential-models/releases/tag/${Uri.encodeComponent(relTag)}',
              'source_commit': sourceCommit,
              'attestation_workflow': workflowId,
              'attestation_digest': measDigest,
            });
          }
        }
      }
    }

    // ------------------------------------------------------------------
    // 3. Comprehensive diff & independent approval verification (H2 / M3)
    // ------------------------------------------------------------------
    final diff = RedpillInventoryDiff.compare(
      previousFeed: previousFeed,
      gateways: gateways,
      models: models,
      composeProfiles: composeProfiles,
    );
    _appendInventorySummary(
      report: report,
      gateways: gateways,
      models: models,
      skippedModels: skippedModels,
    );

    if (leftOut.isNotEmpty) {
      report
        ..writeln()
        ..writeln('## Left out, because it is not approved');
      for (final item in leftOut) {
        report.writeln('- $item');
      }
      stdout.writeln('Left out, not approved: ${leftOut.join('; ')}');
    }

    final notBefore = now.millisecondsSinceEpoch ~/ 1000;
    final expiresAt =
        now.add(Duration(days: validityDays)).millisecondsSinceEpoch ~/ 1000;
    final feedMap = <String, dynamic>{
      'schema': redpillFeedSchema,
      'sequence': nextSeq,
      'published_at': notBefore,
      'not_before': notBefore,
      'expires_at': expiresAt,
      'accepted_releases_sequence': acceptedSeq,
      'gateways': gateways,
      'models': models,
      'revocations': cumulativeRevocations.toList()..sort(),
    };
    final canonicalBytes = utf8.encode(canonicalJson(feedMap));

    final approvalBlockers = <String>[...reviewWarnings];
    if (independentApproval != null) {
      try {
        verifyCandidateFeedForPublication(
          candidatePayloadBytes: canonicalBytes,
          root: root,
          approval: independentApproval,
          now: now,
          previousBaseline: previousBaseline,
          bootstrapInitial: bootstrapInitial,
          composeProfiles: composeProfiles,
        );
      } on FormatException catch (e) {
        approvalBlockers.add(e.message);
      }
    } else {
      approvalBlockers.add(
        'Independent offline deployment approval (approval.json) not supplied',
      );
    }

    writeSecurityReviewReport(
      report: report,
      diff: diff,
      approvalBlockers: approvalBlockers,
    );

    File(outPayload).writeAsBytesSync(canonicalBytes, flush: true);
    File(outReport).writeAsStringSync(report.toString(), flush: true);
    stdout.writeln(
      'Ingested ${gateways.length} gateway(s), ${models.length} model entries -> $outPayload',
    );
    if (!candidateOnly && approvalBlockers.isNotEmpty) {
      throw _ReviewRequiredException(approvalBlockers.join('; '));
    }
  } finally {
    client.close(force: true);
    tempDir.deleteSync(recursive: true);
  }
}

void _appendInventorySummary({
  required StringBuffer report,
  required List<Map<String, dynamic>> gateways,
  required List<Map<String, dynamic>> models,
  required List<String> skippedModels,
}) {
  report.writeln('## Admitted Gateways');
  for (final gw in gateways) {
    report.writeln(
      '- `${gw['release_tag']}` (`app_id=${gw['app_id']}`, `os=${gw['os_image']}`, '
      '`compose=${gw['compose_sha256']}`, `tls_spki=${gw['tls_spki_sha256']}`)',
    );
  }
  report.writeln();
  report.writeln('## Admitted Model Deployments (${models.length} entries)');
  final distinctModels =
      models.map((m) => m['model'] as String).toSet().toList()..sort();
  for (final m in distinctModels) {
    final tags = models
        .where((e) => e['model'] == m)
        .map((e) => e['release_tag'] as String)
        .toSet()
        .toList()
      ..sort();
    report.writeln('- `$m`: ${tags.map((t) => '`$t`').join(', ')}');
  }
  if (skippedModels.isNotEmpty) {
    report.writeln();
    report.writeln('## Skipped Releases');
    for (final s in skippedModels) {
      report.writeln('- $s');
    }
  }
}

Future<void> _verifyArtifactAttestation({
  required HttpClient client,
  required Directory tempDir,
  required String repo,
  required String filename,
  required List<int> bytes,
  required String sha256Hex,
  required String expectedWorkflowUri,
  String? predicateType,
  required bool skipGh,
}) async {
  if (!skipGh) {
    final artifactFile = File('${tempDir.path}/$filename')
      ..writeAsBytesSync(bytes, flush: true);
    final res = await Process.run('gh', [
      'attestation',
      'verify',
      artifactFile.path,
      '-R',
      repo,
      '--cert-identity',
      expectedWorkflowUri,
      if (predicateType != null) ...['--predicate-type', predicateType],
      '--deny-self-hosted-runners',
    ]);
    if (res.exitCode != 0) {
      throw FormatException(
        'gh attestation verify failed for $repo/$filename ($sha256Hex): ${res.stderr}',
      );
    }
    return;
  }

  // Audit-only fallback when `gh` is unavailable locally: confirm GitHub
  // Artifact Attestations API contains a Sigstore bundle whose DSSE subject
  // matches `sha256Hex` and whose Fulcio leaf certificate SAN URI equals
  // `expectedWorkflowUri`.
  final attBytes = await _httpGetBytes(
    client,
    Uri.parse(
        'https://api.github.com/repos/$repo/attestations/sha256:$sha256Hex'),
  );
  final attJson = decodeRedpillJsonObject(utf8.decode(attBytes));
  final list = (attJson['attestations'] as List).cast<Map<String, dynamic>>();
  for (final item in list) {
    final bundle = item['bundle'] as Map<String, dynamic>;
    final dsse = bundle['dsseEnvelope'] as Map<String, dynamic>;
    final stmt = decodeRedpillJsonObject(
      utf8.decode(base64Decode(dsse['payload'] as String)),
    );
    if (predicateType != null && stmt['predicateType'] != predicateType) {
      continue;
    }
    final subjects = (stmt['subject'] as List).cast<Map<String, dynamic>>();
    final digestMatched = subjects.any(
      (s) => (s['digest'] as Map<String, dynamic>?)?['sha256'] == sha256Hex,
    );
    if (!digestMatched) continue;
    final certDer = base64Decode(
      ((bundle['verificationMaterial'] as Map<String, dynamic>)['certificate']
          as Map<String, dynamic>)['rawBytes'] as String,
    );
    final certFile = File('${tempDir.path}/$filename.der')
      ..writeAsBytesSync(certDer, flush: true);
    final x509 = await Process.run('openssl', [
      'x509',
      '-inform',
      'DER',
      '-in',
      certFile.path,
      '-noout',
      '-text',
    ]);
    if (x509.exitCode == 0 &&
        (x509.stdout as String).contains('URI:$expectedWorkflowUri')) {
      return;
    }
  }
  throw FormatException(
    'No matching Sigstore attestation bundle for $repo/$filename ($expectedWorkflowUri)',
  );
}

Future<List<int>> _httpGetBytes(HttpClient client, Uri uri) async {
  final req = await client.getUrl(uri);
  req.headers.set(HttpHeaders.acceptHeader, 'application/vnd.github+json');
  final token =
      Platform.environment['GITHUB_TOKEN'] ?? Platform.environment['GH_TOKEN'];
  if (token != null &&
      token.isNotEmpty &&
      (uri.host == 'github.com' || uri.host == 'api.github.com')) {
    req.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
  }
  final resp = await req.close();
  final chunks = await resp.toList();
  final bytes = chunks.expand((c) => c).toList();
  if (resp.statusCode != 200) {
    throw HttpException('HTTP ${resp.statusCode} fetching $uri');
  }
  return bytes;
}

Future<String> _readEd25519PubHex(String pemPath) async {
  final result = await Process.run(
    'openssl',
    ['pkey', '-pubin', '-in', pemPath, '-outform', 'DER'],
    stdoutEncoding: null,
  );
  if (result.exitCode != 0) throw const FormatException('Invalid public PEM');
  final der = result.stdout as List<int>;
  const header = [
    0x30,
    0x2a,
    0x30,
    0x05,
    0x06,
    0x03,
    0x2b,
    0x65,
    0x70,
    0x03,
    0x21,
    0x00,
  ];
  if (der.length != 44 ||
      !List.generate(header.length, (i) => der[i] == header[i])
          .every((ok) => ok)) {
    throw const FormatException('Expected Ed25519 SubjectPublicKeyInfo PEM');
  }
  return der
      .sublist(header.length)
      .map((b) => b.toRadixString(16).padLeft(2, '0'))
      .join();
}

Future<List<int>> _signEd25519(List<int> payload, String keyPath) async {
  final tmp = Directory.systemTemp.createTempSync('sanctum-sign-');
  try {
    final f = File('${tmp.path}/payload.bin')..writeAsBytesSync(payload);
    final res = await Process.run(
      'openssl',
      ['pkeyutl', '-sign', '-rawin', '-inkey', keyPath, '-in', f.path],
      stdoutEncoding: null,
    );
    if (res.exitCode != 0) throw const FormatException('openssl sign failed');
    final sig = res.stdout as List<int>;
    if (sig.length != 64) throw const FormatException('Expected Ed25519 key');
    return sig;
  } finally {
    tmp.deleteSync(recursive: true);
  }
}

/// The newest releases of the gateway, or exactly the approved ones. Those are
/// asked for by name, because newer releases push them off the first page.
Future<List<Map<String, dynamic>>> _gatewayReleases(
  HttpClient client,
  RedpillDeploymentApprovalDocument? onlyApproved,
  Set<String> leftOut,
) async {
  const api =
      'https://api.github.com/repos/Dstack-TEE/private-ai-gateway/releases';
  final newest = (jsonDecode(utf8.decode(
    await _httpGetBytes(client, Uri.parse('$api?per_page=15')),
  )) as List)
      .cast<Map<String, dynamic>>();
  if (onlyApproved == null) return newest;
  final approved = {for (final gw in onlyApproved.gateways) gw.releaseTag};
  for (final release in newest) {
    final tag = release['tag_name'] as String? ?? '';
    if (tag.startsWith('gateway-stable-') && !approved.contains(tag)) {
      leftOut.add('gateway $tag');
    }
  }
  return [
    for (final tag in approved)
      decodeRedpillJsonObject(utf8.decode(await _httpGetBytes(
        client,
        Uri.parse('$api/tags/${Uri.encodeComponent(tag)}'),
      ))),
  ];
}
