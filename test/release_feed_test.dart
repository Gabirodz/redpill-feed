import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:test/test.dart';
import 'package:redpill_feed/redpill_canonical_json.dart';
import 'package:redpill_feed/redpill_compose_review.dart';
import 'package:redpill_feed/redpill_feed_manifest.dart';
import 'package:redpill_feed/redpill_feed_trust.dart';
import 'package:redpill_feed/redpill_release_tooling.dart';

final class _Key {
  _Key(this.id, this.pair, this.pubHex);
  final String id;
  final SimpleKeyPair pair;
  final String pubHex;

  static Future<_Key> gen(String id) async {
    final pair = await Ed25519().newKeyPair();
    final pub = await pair.extractPublicKey();
    return _Key(
      id,
      pair,
      pub.bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
    );
  }
}

Future<Uint8List> _sign(
    Map<String, dynamic> payload, List<_Key> signers) async {
  final bytes = utf8.encode(canonicalJson(payload));
  final ed = Ed25519();
  final sigs = <Map<String, String>>[];
  for (final s in signers) {
    final sig = await ed.sign(bytes, keyPair: s.pair);
    sigs.add({'key_id': s.id, 'sig': base64Encode(sig.bytes)});
  }
  return Uint8List.fromList(utf8.encode(canonicalJson({
    'schema': redpillEnvelopeSchema,
    'payload': base64Encode(bytes),
    'signatures': sigs,
  })));
}

String _compose({
  String image =
      'ghcr.io/phala/sglang:r1@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
  String extraYaml = '',
}) =>
    jsonEncode({
      'runner': 'docker-compose',
      'docker_compose_file': 'services:\n  app:\n    image: $image\n$extraYaml',
    });

const _gateway = 'gateway-stable-2026-12-19';

void main() {
  late _Key root1;
  late _Key root2;
  late _Key approver1;
  late _Key feed1;
  late _Key rogue;
  late DateTime now;

  setUpAll(() async {
    root1 = await _Key.gen('root-1');
    root2 = await _Key.gen('root-2');
    approver1 = await _Key.gen('approver-1');
    feed1 = await _Key.gen('feed-1');
    rogue = await _Key.gen('rogue-1');
  });

  setUp(() {
    now = DateTime.utc(2026, 12, 19, 12, 0, 0);
  });

  Future<(RedpillRootDocument, Uint8List)> makeRoot({
    required _Key rootKey,
    List<_Key>? approvalSigners,
    int version = 1,
    List<String> revokedComposes = const [],
    List<String> revokedKeyIds = const [],
  }) async {
    final env = await _sign({
      'schema': redpillRootSchema,
      'root_version': version,
      'not_before':
          now.subtract(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000,
      'expires_at':
          now.add(const Duration(days: 180)).millisecondsSinceEpoch ~/ 1000,
      'threshold': 1,
      'root_keys': [
        {'key_id': rootKey.id, 'public_key': rootKey.pubHex},
      ],
      'reviewed_signers': <Map<String, String>>[],
      if (approvalSigners != null)
        'approval_signers': [
          for (final k in approvalSigners)
            {'key_id': k.id, 'public_key': k.pubHex},
        ],
      if (approvalSigners != null) 'approval_threshold': 1,
      if (approvalSigners != null) 'minimum_approval_sequence': 1,
      'feed_signers': [
        {'key_id': feed1.id, 'public_key': feed1.pubHex},
      ],
      'revoked_key_ids': revokedKeyIds,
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
      'approved_kms_ca_spkis': [redpillReferencePhalaFastEthKmsCaSpki],
      'approved_kms_root_keys': [redpillReferencePhalaFastEthKmsRootKey],
      'allowed_gateway_origin': redpillGatewayOrigin,
      'allowed_model_origin_suffixes': ['.phala.com'],
      'revoked_composes': revokedComposes,
    }, [
      rootKey
    ]);
    final doc = await RedpillRootDocument.verifyBootstrap(
      envelopeBytes: env,
      now: now,
      minimumRootVersion: 1,
    );
    return (doc, env);
  }

  Map<String, dynamic> feedMap({
    required int seq,
    required DateTime at,
    required String gwComposeHash,
    required String modelComposeHash,
    List<String> revocations = const [],
    String modelId = 'qwen/qwen4-35b-a3b',
    int acceptedSeq = 44,
    bool emptyModels = false,
  }) {
    final pub = at.millisecondsSinceEpoch ~/ 1000;
    return {
      'schema': redpillFeedSchema,
      'sequence': seq,
      'published_at': pub,
      'not_before': pub - 60,
      'expires_at':
          at.add(const Duration(days: 7)).millisecondsSinceEpoch ~/ 1000,
      'accepted_releases_sequence': acceptedSeq,
      'gateways': [
        {
          'id': 'gw-$seq',
          'release_tag': 'gateway-stable-2026-12-19',
          'origin': redpillGatewayOrigin,
          'tls_spki_sha256': '11' * 32,
          'app_id': '6d86f66284694c6aa0db98edcf538248aeb3f10f',
          'compose_sha256': gwComposeHash,
          'os_image': redpillReferenceDstack067OsImage,
          'os_image_sha256': redpillReferenceDstack067OsHash,
          'production_os': true,
          'mrtd': '22' * 48,
          'rtmr0_2': ['33' * 48, '44' * 48, '55' * 48],
          'kms_ca_spki': redpillReferencePhalaFastEthKmsCaSpki,
          'kms_root_public_key': redpillReferencePhalaFastEthKmsRootKey,
          'vcpus': 16,
          'memory_bytes': 34359738368,
          'images': [
            'ghcr.io/redpill-ai/private-ai-launcher@sha256:${'aa' * 32}'
          ],
          'source':
              'https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-19',
          'repo_commit': 'a4b52d3838054dd913fc31648904c03d979491e0',
          'launcher_image':
              'ghcr.io/redpill-ai/private-ai-launcher@sha256:${'aa' * 32}',
          'attestation_workflow':
              'https://github.com/Dstack-TEE/private-ai-gateway/.github/workflows/gateway-release.yml@refs/tags/gateway-stable-2026-12-19',
          'attestation_digest': '66' * 32,
        },
      ],
      'models': emptyModels
          ? <Map<String, dynamic>>[]
          : [
              {
                'id': 'model-$seq',
                'model': modelId,
                'workload': 'qwen4-35b-a3b-cohost',
                'release_tag': 'qwen4-35b-a3b-cohost/2026-12-13',
                'app_id': '12af0aa4f9c0a4ec8564cdbca7479cbf04c5ea97',
                'compose_sha256': modelComposeHash,
                'os_image': redpillReferenceDstack067OsImage,
                'os_image_sha256': redpillReferenceDstack067OsHash,
                'production_os': true,
                'kms_ca_spki': redpillReferencePhalaFastEthKmsCaSpki,
                'images': ['ghcr.io/phala/sglang:r1@sha256:${'bb' * 32}'],
                'source':
                    'https://github.com/Phala-Network/confidential-models/releases/tag/qwen4-35b-a3b-cohost%2F2026-12-13',
                'source_commit': '4c314391dedb80662e6b8a6b692fbbba65461887',
                'attestation_workflow':
                    'https://github.com/Phala-Network/confidential-models/.github/workflows/release-publish.yml@refs/tags/qwen4-35b-a3b-cohost/2026-12-13',
                'attestation_digest': '77' * 32,
              },
            ],
      'revocations': revocations,
    };
  }

  group('H2 — Independent software approval enforcement', () {
    test(
        'rejects feed signer attempting to sign approval, rejects missing approval, allows unchanged routine renewal',
        () async {
      final (root, _) =
          await makeRoot(rootKey: root1, approvalSigners: [approver1]);
      final gwCompose = _compose(
        image: 'ghcr.io/redpill-ai/private-ai-launcher@sha256:${'aa' * 32}',
      );
      final modelCompose = _compose();
      final gwProfile = RedpillComposeSecurityProfile.analyze(gwCompose);
      final modelProfile = RedpillComposeSecurityProfile.analyze(modelCompose);
      final profiles = {
        gwProfile.composeSha256: gwProfile,
        modelProfile.composeSha256: modelProfile,
      };

      final f1 = feedMap(
        seq: 1,
        at: now,
        gwComposeHash: gwProfile.composeSha256,
        modelComposeHash: modelProfile.composeSha256,
      );
      final f1Bytes = utf8.encode(canonicalJson(f1));
      final f1Env = await _sign(f1, [feed1]);
      await RedpillFeedDocument.verify(
        envelopeBytes: f1Env,
        root: root,
        now: now,
        minimumSequence: 1,
      );

      // Online feed_signer CANNOT sign approval.json!
      final appPayload = decodeRedpillJsonObject(utf8.decode(
        buildIndependentApprovalPayload(
          root: root,
          candidateFeedMap: f1,
          sequence: 1,
          now: now,
          validity: const Duration(days: 30),
          composeProfiles: profiles,
        ),
      ));
      final forgedAppByFeedKey = await _sign(appPayload, [feed1]);
      await expectLater(
        RedpillDeploymentApprovalDocument.verify(
          envelopeBytes: forgedAppByFeedKey,
          root: root,
          now: now,
          minimumSequence: 1,
        ),
        throwsFormatException,
      );

      // Properly signed by offline independent approver succeeds!
      final validAppEnv = await _sign(appPayload, [approver1]);
      final approval = await RedpillDeploymentApprovalDocument.verify(
        envelopeBytes: validAppEnv,
        root: root,
        now: now,
        minimumSequence: 1,
      );

      // Explicit authorized initial bootstrap succeeds.
      verifyCandidateFeedForPublication(
        candidatePayloadBytes: f1Bytes,
        root: root,
        approval: approval,
        now: now,
        bootstrapInitial: true,
        composeProfiles: profiles,
      );

      // Routine renewal of unchanged inventory (seq 2) succeeds WITHOUT re-signing approval.json!
      final t2 = now.add(const Duration(hours: 6));
      final f2 = feedMap(
        seq: 2,
        at: t2,
        gwComposeHash: gwProfile.composeSha256,
        modelComposeHash: modelProfile.composeSha256,
      );
      final baseline1 = await authenticatePreviousFeedSnapshot(
        envelopeBytes: f1Env,
        root: root,
        now: t2,
      );
      verifyCandidateFeedForPublication(
        candidatePayloadBytes: utf8.encode(canonicalJson(f2)),
        root: root,
        approval: approval,
        now: t2,
        previousBaseline: baseline1,
        composeProfiles: profiles,
      );

      // Changed model compose rejected without new offline approval!
      final changedModel =
          _compose(extraYaml: '    environment:\n      LOG_LEVEL: debug\n');
      final changedModelProfile =
          RedpillComposeSecurityProfile.analyze(changedModel);
      final fChangedModel = feedMap(
        seq: 2,
        at: t2,
        gwComposeHash: gwProfile.composeSha256,
        modelComposeHash: changedModelProfile.composeSha256,
      );
      expect(
        () => verifyCandidateFeedForPublication(
          candidatePayloadBytes: utf8.encode(canonicalJson(fChangedModel)),
          root: root,
          approval: approval,
          now: t2,
          previousBaseline: baseline1,
          composeProfiles: {
            ...profiles,
            changedModelProfile.composeSha256: changedModelProfile,
          },
        ),
        throwsFormatException,
      );

      // Changed gateway compose rejected without new offline approval!
      final fChangedGw = feedMap(
        seq: 2,
        at: t2,
        gwComposeHash: 'cc' * 32,
        modelComposeHash: modelProfile.composeSha256,
      );
      expect(
        () => verifyCandidateFeedForPublication(
          candidatePayloadBytes: utf8.encode(canonicalJson(fChangedGw)),
          root: root,
          approval: approval,
          now: t2,
          previousBaseline: baseline1,
        ),
        throwsFormatException,
      );

      // Approval from another Root trust context (root2) is rejected!
      final (otherRoot, _) =
          await makeRoot(rootKey: root2, approvalSigners: [approver1]);
      await expectLater(
        RedpillDeploymentApprovalDocument.verify(
          envelopeBytes: validAppEnv,
          root: otherRoot,
          now: now,
          minimumSequence: 1,
        ),
        throwsFormatException,
      );
    });
  });

  group('M2 — Authenticated CI baseline and trusted initialization', () {
    test(
        'authenticates signed previous feed, rejects unsigned/bad-sig/unknown-signer/missing/stripped revocations',
        () async {
      final (root, _) =
          await makeRoot(rootKey: root1, approvalSigners: [approver1]);
      final rev = 'dd' * 32;
      final prevMap = feedMap(
        seq: 4,
        at: now.subtract(const Duration(days: 10)),
        gwComposeHash: 'aa' * 32,
        modelComposeHash: 'bb' * 32,
        revocations: [rev],
      );
      final prevEnv = await _sign(prevMap, [feed1]);

      // 1. Expired signed baseline accepted ONLY for historical continuity (isExpired == true)!
      final baseline = await authenticatePreviousFeedSnapshot(
        envelopeBytes: prevEnv,
        root: root,
        now: now,
        allowExpiredForContinuity: true,
      );
      expect(baseline.sequence, 4);
      expect(baseline.isExpired, isTrue);
      expect(baseline.revocations, contains(rev));
      // Same expired snapshot rejected if current authority is demanded!
      await expectLater(
        authenticatePreviousFeedSnapshot(
          envelopeBytes: prevEnv,
          root: root,
          now: now,
          allowExpiredForContinuity: false,
        ),
        throwsFormatException,
      );

      // 2. Raw unsigned JSON payload rejected!
      await expectLater(
        authenticatePreviousFeedSnapshot(
          envelopeBytes: utf8.encode(canonicalJson(prevMap)),
          root: root,
          now: now,
        ),
        throwsFormatException,
      );

      // 3. Unknown / rogue signer rejected!
      final rogueEnv = await _sign(prevMap, [rogue]);
      await expectLater(
        authenticatePreviousFeedSnapshot(
          envelopeBytes: rogueEnv,
          root: root,
          now: now,
        ),
        throwsFormatException,
      );

      // 4. Missing baseline fails closed (never implicitly triggers bootstrap)!
      final nextMap = feedMap(
        seq: 5,
        at: now,
        gwComposeHash: 'aa' * 32,
        modelComposeHash: 'bb' * 32,
        revocations: [rev],
      );
      final appPayload = decodeRedpillJsonObject(utf8.decode(
        buildIndependentApprovalPayload(
          root: root,
          candidateFeedMap: nextMap,
          sequence: 1,
          now: now,
          validity: const Duration(days: 30),
        ),
      ));
      final approval = await RedpillDeploymentApprovalDocument.verify(
        envelopeBytes: await _sign(appPayload, [approver1]),
        root: root,
        now: now,
        minimumSequence: 1,
      );
      expect(
        () => verifyCandidateFeedForPublication(
          candidatePayloadBytes: utf8.encode(canonicalJson(nextMap)),
          root: root,
          approval: approval,
          now: now,
          previousBaseline: null,
          bootstrapInitial: false,
        ),
        throwsFormatException,
      );

      // 5. Stripping historical revocation rejected!
      final strippedRevMap = feedMap(
        seq: 5,
        at: now,
        gwComposeHash: 'aa' * 32,
        modelComposeHash: 'bb' * 32,
        revocations: const [],
      );
      expect(
        () => verifyCandidateFeedForPublication(
          candidatePayloadBytes: utf8.encode(canonicalJson(strippedRevMap)),
          root: root,
          approval: approval,
          now: now,
          previousBaseline: baseline,
        ),
        throwsFormatException,
      );

      // 6. Empty model inventory regression after established baseline rejected!
      final emptyModelsMap = feedMap(
        seq: 5,
        at: now,
        gwComposeHash: 'aa' * 32,
        modelComposeHash: 'bb' * 32,
        revocations: [rev],
        emptyModels: true,
      );
      expect(
        () => verifyCandidateFeedForPublication(
          candidatePayloadBytes: utf8.encode(canonicalJson(emptyModelsMap)),
          root: root,
          approval: approval,
          now: now,
          previousBaseline: baseline,
        ),
        throwsFormatException,
      );
    });
  });

  test('publishes what was approved, and refuses the rest by name', () async {
    final (root, _) =
        await makeRoot(rootKey: root1, approvalSigners: [approver1]);
    final (other, _) =
        await makeRoot(rootKey: root2, approvalSigners: [approver1]);
    Map<String, dynamic> feed({
      int seq = 5,
      String gateway = 'aa',
      String model = 'bb',
      int accepted = 44,
      int days = 0,
    }) =>
        feedMap(
          seq: seq,
          at: now.add(Duration(days: days)),
          gwComposeHash: gateway * 32,
          modelComposeHash: model * 32,
          acceptedSeq: accepted,
        );
    final approval = await RedpillDeploymentApprovalDocument.verify(
      envelopeBytes: await _sign(
        decodeRedpillJsonObject(utf8.decode(buildIndependentApprovalPayload(
          root: root,
          candidateFeedMap: feed(),
          sequence: 1,
          now: now,
          validity: const Duration(days: 30),
        ))),
        [approver1],
      ),
      root: root,
      now: now,
      minimumSequence: 1,
    );
    final baseline = await authenticatePreviousFeedSnapshot(
      envelopeBytes: await _sign(feed(seq: 4, days: -1), [feed1]),
      root: root,
      now: now,
    );
    RedpillFeedDocument check(
      Map<String, dynamic> candidate, [
      RedpillRootDocument? by,
    ]) =>
        verifyCandidateFeedForPublication(
          candidatePayloadBytes: utf8.encode(canonicalJson(candidate)),
          root: by ?? root,
          approval: approval,
          now: now,
          previousBaseline: baseline,
        );

    expect(check(feed()).sequence, 5);

    // What the job selects, and nothing that differs in one part.
    expect(isApprovedGateway(approval, _gateway, 'aa' * 32), isTrue);
    expect(isApprovedGateway(approval, _gateway, 'ab' * 32), isFalse);
    expect(isApprovedGateway(approval, '$_gateway-1', 'aa' * 32), isFalse);
    bool selects({
      String model = 'qwen/qwen4-35b-a3b',
      String tag = 'qwen4-35b-a3b-cohost/2026-12-13',
      String app = '12af0aa4f9c0a4ec8564cdbca7479cbf04c5ea97',
      String compose = 'bb',
    }) =>
        isApprovedModel(
          approval,
          model: model,
          releaseTag: tag,
          appId: app,
          composeHash: compose * 32,
        );
    expect(selects(), isTrue);
    expect(selects(model: 'qwen/another'), isFalse);
    expect(selects(tag: 'qwen4-35b-a3b-cohost/2026-12-14'), isFalse);
    expect(selects(app: '00' * 20), isFalse);
    expect(selects(compose: 'bc'), isFalse);
    for (final (candidate, by, reason) in [
      (feed(), other, 'approval-trust-context-mismatch'),
      (feed(gateway: 'ab'), null, 'candidate-gateway-unapproved'),
      (feed(model: 'bc'), null, 'candidate-model-unapproved'),
      (feed(accepted: 43), null, 'accepted-releases-rollback'),
    ]) {
      expect(
        () => check(candidate, by),
        throwsA(isA<FormatException>()
            .having((e) => e.message, 'message', startsWith(reason))),
        reason: reason,
      );
    }
    expect(() => check(feed(seq: 4)), throwsFormatException);
  });

  group('M3 — Comprehensive compose & telemetry security review', () {
    test(
        'detects logging destinations, collectors, journald, env, command args, mounts, and rejects unsupported compose features',
        () {
      final clean = _compose();
      final withCollector = jsonEncode({
        'runner': 'docker-compose',
        'docker_compose_file': '''
services:
  app:
    image: ghcr.io/phala/sglang:r1@sha256:${'bb' * 32}
    command: ["--port", "8000", "--log-requests"]
    environment:
      RUST_LOG: debug
  telemetry-shipper:
    image: ghcr.io/phala/cvm-log-collector@sha256:${'cc' * 32}
    privileged: true
    volumes:
      - /run/log/journal:/run/log/journal:ro
    environment:
      LOKI_URL: https://grafana.phala.network/loki-onboard/push/123
''',
      });
      final changedArgsSameImage = _compose(
        extraYaml: '    command: ["--port", "8001"]\n',
      );
      final changedEnvSameImage = _compose(
        extraYaml:
            '    environment:\n      OTEL_EXPORTER_OTLP_ENDPOINT: https://otel.example.com\n',
      );

      final pClean = RedpillComposeSecurityProfile.analyze(clean);
      final pCollector = RedpillComposeSecurityProfile.analyze(withCollector);
      final pArgs = RedpillComposeSecurityProfile.analyze(changedArgsSameImage);
      final pEnv = RedpillComposeSecurityProfile.analyze(changedEnvSameImage);

      expect(pClean.telemetryPolicy, RedpillTelemetryPolicy.noExternalEgress);
      expect(pCollector.telemetryPolicy,
          RedpillTelemetryPolicy.externalLoggingPresent);
      expect(pCollector.collectorServices, isNotEmpty);
      expect(pCollector.journaldMounts, isNotEmpty);
      expect(pCollector.externalLogDestinations, isNotEmpty);
      expect(pCollector.privilegedServices, contains('telemetry-shipper'));
      expect(pCollector.suspiciousEnvFlags, isNotEmpty);

      // Unchanged image name with changed command or env produces distinct profile & compose hashes!
      expect(pArgs.profileSha256, isNot(pClean.profileSha256));
      expect(pEnv.profileSha256, isNot(pClean.profileSha256));
      expect(pEnv.externalLogDestinations, isNotEmpty);

      // Diff accurately reports changed model deployments and telemetry profiles.
      final fPrev = feedMap(
        seq: 1,
        at: now,
        gwComposeHash: 'aa' * 32,
        modelComposeHash: pClean.composeSha256,
      );
      final fNext = feedMap(
        seq: 2,
        at: now,
        gwComposeHash: 'aa' * 32,
        modelComposeHash: pCollector.composeSha256,
      );
      final diff = RedpillInventoryDiff.compare(
        previousFeed: fPrev,
        gateways: (fNext['gateways'] as List).cast<Map<String, dynamic>>(),
        models: (fNext['models'] as List).cast<Map<String, dynamic>>(),
        composeProfiles: {pCollector.composeSha256: pCollector},
      );
      expect(diff.hasSecurityChanges, isTrue);
      expect(diff.addedModels, isNotEmpty);
      expect(diff.removedModels, isNotEmpty);
      expect(
          diff.telemetryFindings.single, contains('external_logging_present'));

      // Rejects ambiguous / unsupported compose constructs (`include`, `build`, mutable tag).
      expect(
        () => RedpillComposeSecurityProfile.analyze(jsonEncode({
          'runner': 'docker-compose',
          'docker_compose_file':
              'include:\n  - other.yml\nservices:\n  app:\n    image: ghcr.io/a/b@sha256:${'aa' * 32}\n',
        })),
        throwsFormatException,
      );
      expect(
        () => RedpillComposeSecurityProfile.analyze(jsonEncode({
          'runner': 'docker-compose',
          'docker_compose_file':
              'services:\n  app:\n    image: ghcr.io/a/b:latest\n',
        })),
        throwsFormatException,
      );
    });
  });
}
