import 'dart:convert';

import 'package:cryptography/cryptography.dart';

import 'redpill_canonical_json.dart';
import 'redpill_compose_review.dart';
import 'redpill_release_manifest.dart';
import 'redpill_security_policy.dart';

/// TUF-inspired multi-role signed release metadata schemas for Sanctum's
/// RedPill in-app update system.
///
/// NOTE: This is a scoped multi-role signed-metadata design (offline Root +
/// independent offline Approval Signer + narrowly delegated `feed_signer` +
/// optional offline `reviewed_signer`), NOT a claim of full TUF specification
/// compliance.
const redpillRootSchema = 'sanctum.redpill.root/v1';
const redpillApprovalSchema = 'sanctum.redpill.approval/v1';
const redpillFeedSchema = 'sanctum.redpill.feed/v2';
const redpillEnvelopeSchema = 'sanctum.redpill.envelope/v1';
const redpillStateSnapshotSchema = 'sanctum.redpill.state-snapshot/v1';

const redpillFeedMaxBytes = 512 * 1024;
const redpillMaxFeedValidity = Duration(days: 14);
const redpillMaxApprovalValidity = Duration(days: 90);
const redpillMaxRootValidity = Duration(days: 365);
const redpillGatewayOrigin = 'https://api.redpill.ai';

final _keyIdRe = RegExp(r'^[a-z0-9][a-z0-9._-]{0,63}$');
final _deploymentIdRe = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$');
final _modelIdRe = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$');
final _imageRe = RegExp(r'^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$');
final _originSuffixRe = RegExp(r'^\.[a-z0-9][a-z0-9.-]*[a-z0-9]$');
const _kmsCaPrefix = '3059301306072a8648ce3d020106082a8648ce3d03010703420004';

bool redpillValidModelId(Object? value) =>
    value is String && _modelIdRe.hasMatch(value) && !value.contains('..');

/// A named Ed25519 verification key inside [RedpillRootDocument].
final class RedpillSignerKey {
  const RedpillSignerKey({
    required this.keyId,
    required this.publicKeyHex,
    required this.publicKeyBytes,
  });

  final String keyId;
  final String publicKeyHex;
  final List<int> publicKeyBytes;

  static RedpillSignerKey parse(Map<String, dynamic> raw) {
    _exactFields(raw, const {'key_id', 'public_key'});
    final keyId = raw['key_id'];
    final pubHex = raw['public_key'];
    _require(keyId is String && _keyIdRe.hasMatch(keyId));
    _require(redpillHex(pubHex, 64));
    final bytes = redpillHexBytes(pubHex, 32);
    return RedpillSignerKey(
      keyId: keyId as String,
      publicKeyHex: pubHex as String,
      publicKeyBytes: List<int>.unmodifiable(bytes),
    );
  }
}

/// A signed canonical payload envelope carrying one or more Ed25519 signatures.
final class RedpillSignedEnvelope {
  const RedpillSignedEnvelope._({
    required this.payloadBytes,
    required this.signatures,
  });

  final List<int> payloadBytes;
  final Map<String, List<int>> signatures;

  static RedpillSignedEnvelope parse(List<int> envelopeBytes) {
    if (envelopeBytes.isEmpty || envelopeBytes.length > redpillFeedMaxBytes) {
      throw const FormatException('envelope-size');
    }
    final text = utf8.decode(envelopeBytes);
    final map = decodeRedpillJsonObject(text);
    _exactFields(map, const {'schema', 'payload', 'signatures'});
    _require(map['schema'] == redpillEnvelopeSchema);
    final payloadB64 = map['payload'];
    final rawSigs = map['signatures'];
    _require(payloadB64 is String && payloadB64.isNotEmpty);
    _require(rawSigs is List && rawSigs.isNotEmpty && rawSigs.length <= 16);
    final payloadBytes = base64Decode(payloadB64 as String);
    if (payloadBytes.isEmpty || payloadBytes.length > redpillFeedMaxBytes) {
      throw const FormatException('envelope-payload-size');
    }
    final sigs = <String, List<int>>{};
    for (final item in rawSigs as List) {
      if (item is! Map<String, dynamic>) {
        throw const FormatException('envelope-signature');
      }
      _exactFields(item, const {'key_id', 'sig'});
      final keyId = item['key_id'];
      final sigB64 = item['sig'];
      _require(keyId is String &&
          _keyIdRe.hasMatch(keyId) &&
          !sigs.containsKey(keyId) &&
          sigB64 is String);
      final sigBytes = base64Decode(sigB64 as String);
      _require(sigBytes.length == 64);
      sigs[keyId as String] = List<int>.unmodifiable(sigBytes);
    }
    return RedpillSignedEnvelope._(
      payloadBytes: List<int>.unmodifiable(payloadBytes),
      signatures: Map<String, List<int>>.unmodifiable(sigs),
    );
  }

  /// Verifies that at least [threshold] distinct authorized, non-revoked keys
  /// signed the exact [payloadBytes]. Returns the verified signer key IDs.
  Future<Set<String>> verifyThreshold({
    required Map<String, RedpillSignerKey> allowedKeys,
    required Set<String> revokedKeyIds,
    required int threshold,
  }) async {
    _require(threshold >= 1 && allowedKeys.length >= threshold);
    final ed25519 = Ed25519();
    final verified = <String>{};
    for (final entry in signatures.entries) {
      final keyId = entry.key;
      if (revokedKeyIds.contains(keyId)) continue;
      final key = allowedKeys[keyId];
      if (key == null) continue;
      final ok = await ed25519.verify(
        payloadBytes,
        signature: Signature(
          entry.value,
          publicKey:
              SimplePublicKey(key.publicKeyBytes, type: KeyPairType.ed25519),
        ),
      );
      if (ok) {
        verified.add(keyId);
      }
    }
    if (verified.length < threshold) {
      throw const FormatException('envelope-signature-threshold');
    }
    return Set<String>.unmodifiable(verified);
  }
}

/// Approved production OS image pinned by the offline Root authority.
final class RedpillApprovedOsImage {
  const RedpillApprovedOsImage({
    required this.name,
    required this.sha256,
  });

  final String name;
  final String sha256;
}

/// Offline-signed root-of-trust document (`sanctum.redpill.root/v1`).
///
/// Only this role may rotate/revoke delegated signing keys, approve production
/// OS images or KMS roots, raise minimum sequence floors, or declare emergency
/// root-level compose revocations.
final class RedpillRootDocument {
  const RedpillRootDocument._({
    required this.rootVersion,
    required this.notBefore,
    required this.expiresAt,
    required this.digest,
    required this.threshold,
    required this.rootKeys,
    required this.reviewedSigners,
    required this.approvalSigners,
    required this.approvalThreshold,
    required this.feedSigners,
    required this.revokedKeyIds,
    required this.minimumReviewedSequence,
    required this.minimumApprovalSequence,
    required this.minimumFeedSequence,
    required this.minimumClientProtocol,
    required this.approvedOsImages,
    required this.approvedKmsCaSpkis,
    required this.approvedKmsRootKeys,
    required this.allowedGatewayOrigin,
    required this.allowedModelOriginSuffixes,
    required this.revokedComposes,
  });

  final int rootVersion;
  final DateTime notBefore;
  final DateTime expiresAt;
  final String digest;
  final int threshold;
  final Map<String, RedpillSignerKey> rootKeys;
  final Map<String, RedpillSignerKey> reviewedSigners;
  final Map<String, RedpillSignerKey> approvalSigners;
  final int approvalThreshold;
  final Map<String, RedpillSignerKey> feedSigners;
  final Set<String> revokedKeyIds;
  final int minimumReviewedSequence;
  final int minimumApprovalSequence;
  final int minimumFeedSequence;
  final int minimumClientProtocol;
  final Map<String, RedpillApprovedOsImage> approvedOsImages;
  final Set<String> approvedKmsCaSpkis;
  final Set<String> approvedKmsRootKeys;
  final String allowedGatewayOrigin;
  final Set<String> allowedModelOriginSuffixes;
  final Set<String> revokedComposes;

  /// Effective independent approval signers for `approval.json`.
  ///
  /// When explicit `approval_signers` are configured in Root, those keys and
  /// `approval_threshold` are required. For backward compatibility with
  /// `root_version=1` documents created before `approval_signers` existed, the
  /// offline `root_keys` (strictly disjoint from `feed_signers`) serve as the
  /// independent approval authority. Online `feed_signers` can NEVER authorize
  /// `approval.json`.
  Map<String, RedpillSignerKey> get effectiveApprovalSigners =>
      approvalSigners.isNotEmpty ? approvalSigners : rootKeys;

  int get effectiveApprovalThreshold =>
      approvalSigners.isNotEmpty ? approvalThreshold : threshold;

  bool isAllowedGatewayOrigin(String origin) =>
      redpillHttpsOrigin(origin) && origin == allowedGatewayOrigin;

  bool isAllowedModelOrigin(String origin) {
    if (!redpillHttpsOrigin(origin)) return false;
    final uri = Uri.tryParse(origin);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.hasPort ||
        uri.hasQuery ||
        uri.hasFragment ||
        uri.path.isNotEmpty ||
        uri.userInfo.isNotEmpty) {
      return false;
    }
    final host = uri.host.toLowerCase();
    if (origin != 'https://$host') return false;
    if (host.startsWith('.') ||
        host.endsWith('.') ||
        host.contains('..') ||
        host.length > 253) {
      return false;
    }
    final labels = host.split('.');
    final validLabels = labels.every(
      (label) =>
          label.isNotEmpty &&
          label.length <= 63 &&
          !label.startsWith('-') &&
          !label.endsWith('-'),
    );
    if (!validLabels) return false;
    return allowedModelOriginSuffixes.any((suffix) {
      final normSuffix = suffix.toLowerCase();
      if (!host.endsWith(normSuffix) || host.length <= normSuffix.length) {
        return false;
      }
      final prefix = host.substring(0, host.length - normSuffix.length);
      return prefix.isNotEmpty && !prefix.endsWith('.');
    });
  }

  /// Parses and validates canonical Root payload structure (without signature
  /// verification). Production code always uses [verifyBootstrap] or
  /// [verifyUpdate].
  static RedpillRootDocument validatePayload(
    List<int> payload, {
    required DateTime now,
    required int minimumRootVersion,
  }) {
    if (payload.isEmpty || payload.length > redpillFeedMaxBytes) {
      throw const FormatException('root-size');
    }
    final source = utf8.decode(payload);
    final data = decodeRedpillJsonObject(source);
    _require(canonicalJson(data) == source);
    const requiredFields = {
      'schema',
      'root_version',
      'not_before',
      'expires_at',
      'threshold',
      'root_keys',
      'reviewed_signers',
      'feed_signers',
      'revoked_key_ids',
      'minimum_reviewed_sequence',
      'minimum_feed_sequence',
      'minimum_client_protocol',
      'approved_os_images',
      'approved_kms_ca_spkis',
      'approved_kms_root_keys',
      'allowed_gateway_origin',
      'allowed_model_origin_suffixes',
      'revoked_composes',
    };
    const optionalFields = {
      'approval_signers',
      'approval_threshold',
      'minimum_approval_sequence',
    };
    _require(data.keys.every(
      (k) => requiredFields.contains(k) || optionalFields.contains(k),
    ));
    _require(requiredFields.every(data.containsKey));
    _require(data['schema'] == redpillRootSchema);
    final rootVersion = data['root_version'];
    _require(rootVersion is int &&
        rootVersion >= minimumRootVersion &&
        rootVersion >= 1 &&
        rootVersion <= 9007199254740991);
    final notBefore = _timestamp(data['not_before']);
    final expiresAt = _timestamp(data['expires_at']);
    _require(!now.isBefore(notBefore) &&
        now.isBefore(expiresAt) &&
        expiresAt.difference(notBefore) <= redpillMaxRootValidity);

    final threshold = data['threshold'];
    final rootKeys = _parseKeyList(data['root_keys'], allowEmpty: false);
    final reviewedSigners =
        _parseKeyList(data['reviewed_signers'], allowEmpty: true);
    final approvalSigners = data.containsKey('approval_signers')
        ? _parseKeyList(data['approval_signers'], allowEmpty: true)
        : <String, RedpillSignerKey>{};
    final approvalThresholdRaw =
        data.containsKey('approval_threshold') ? data['approval_threshold'] : 1;
    final minApprovalSeqRaw = data.containsKey('minimum_approval_sequence')
        ? data['minimum_approval_sequence']
        : 1;
    final feedSigners = _parseKeyList(data['feed_signers'], allowEmpty: true);
    final revokedKeyIds = _stringSet(
      data['revoked_key_ids'],
      _keyIdRe.hasMatch,
    );
    _require(threshold is int && threshold >= 1);
    _require(approvalThresholdRaw is int && approvalThresholdRaw >= 1);
    _require(minApprovalSeqRaw is int &&
        minApprovalSeqRaw >= 1 &&
        minApprovalSeqRaw <= 9007199254740991);
    if (approvalSigners.isNotEmpty) {
      final activeApprovalCount = approvalSigners.keys
          .where((id) => !revokedKeyIds.contains(id))
          .length;
      _require(activeApprovalCount >= (approvalThresholdRaw as int));
    }

    // Ensure separation of authority: a feed signer key must not share public
    // key material with a root key, a reviewed signer key, or an independent
    // approval signer key.
    final rootPubs = rootKeys.values.map((k) => k.publicKeyHex).toSet();
    final reviewedPubs =
        reviewedSigners.values.map((k) => k.publicKeyHex).toSet();
    final approvalPubs =
        approvalSigners.values.map((k) => k.publicKeyHex).toSet();
    for (final feedKey in feedSigners.values) {
      _require(!rootPubs.contains(feedKey.publicKeyHex) &&
          !reviewedPubs.contains(feedKey.publicKeyHex) &&
          !approvalPubs.contains(feedKey.publicKeyHex));
    }

    final activeRootCount =
        rootKeys.keys.where((id) => !revokedKeyIds.contains(id)).length;
    _require(activeRootCount >= (threshold as int));

    final minReviewedSeq = data['minimum_reviewed_sequence'];
    final minFeedSeq = data['minimum_feed_sequence'];
    final minProtocol = data['minimum_client_protocol'];
    _require(minReviewedSeq is int &&
        minReviewedSeq >= 1 &&
        minReviewedSeq <= 9007199254740991);
    _require(
        minFeedSeq is int && minFeedSeq >= 1 && minFeedSeq <= 9007199254740991);
    _require(minProtocol is int && minProtocol >= 1 && minProtocol <= 1000);

    final rawOs = data['approved_os_images'];
    _require(rawOs is List && rawOs.isNotEmpty && rawOs.length <= 64);
    final approvedOs = <String, RedpillApprovedOsImage>{};
    for (final entry in rawOs as List) {
      if (entry is! Map<String, dynamic>) {
        throw const FormatException('root-os');
      }
      _exactFields(entry, const {'name', 'os_image_sha256', 'production_os'});
      final name = entry['name'];
      final hash = entry['os_image_sha256'];
      _require(name is String &&
          _deploymentIdRe.hasMatch(name) &&
          redpillHex(hash, 64) &&
          entry['production_os'] == true &&
          !approvedOs.containsKey(hash));
      approvedOs[hash as String] = RedpillApprovedOsImage(
        name: name as String,
        sha256: hash,
      );
    }

    final approvedKmsCa = _stringSet(
      data['approved_kms_ca_spkis'],
      (s) => redpillHex(s, 182) && s.startsWith(_kmsCaPrefix),
    );
    _require(approvedKmsCa.isNotEmpty);

    final approvedKmsRoot = _stringSet(
      data['approved_kms_root_keys'],
      (s) => redpillHex(s, 66) && (s.startsWith('02') || s.startsWith('03')),
    );
    _require(approvedKmsRoot.isNotEmpty);

    final gatewayOrigin = data['allowed_gateway_origin'];
    _require(gatewayOrigin == redpillGatewayOrigin);

    final modelSuffixes = _stringSet(
      data['allowed_model_origin_suffixes'],
      _originSuffixRe.hasMatch,
    );
    _require(modelSuffixes.isNotEmpty);

    final revokedComposes = _stringSet(
      data['revoked_composes'],
      (s) => redpillHex(s, 64),
    );

    return RedpillRootDocument._(
      rootVersion: rootVersion as int,
      notBefore: notBefore,
      expiresAt: expiresAt,
      digest: redpillSha256(payload),
      threshold: threshold,
      rootKeys: Map.unmodifiable(rootKeys),
      reviewedSigners: Map.unmodifiable(reviewedSigners),
      approvalSigners: Map.unmodifiable(approvalSigners),
      approvalThreshold: approvalThresholdRaw as int,
      feedSigners: Map.unmodifiable(feedSigners),
      revokedKeyIds: Set.unmodifiable(revokedKeyIds),
      minimumReviewedSequence: minReviewedSeq as int,
      minimumApprovalSequence: minApprovalSeqRaw as int,
      minimumFeedSequence: minFeedSeq as int,
      minimumClientProtocol: minProtocol as int,
      approvedOsImages: Map.unmodifiable(approvedOs),
      approvedKmsCaSpkis: Set.unmodifiable(approvedKmsCa),
      approvedKmsRootKeys: Set.unmodifiable(approvedKmsRoot),
      allowedGatewayOrigin: gatewayOrigin as String,
      allowedModelOriginSuffixes: Set.unmodifiable(modelSuffixes),
      revokedComposes: Set.unmodifiable(revokedComposes),
    );
  }

  /// Verifies the initial trusted bootstrap Root envelope (self-signed by its
  /// embedded root keys, which are compiled into the APK).
  static Future<RedpillRootDocument> verifyBootstrap({
    required List<int> envelopeBytes,
    required DateTime now,
    required int minimumRootVersion,
  }) async {
    final envelope = RedpillSignedEnvelope.parse(envelopeBytes);
    final doc = validatePayload(
      envelope.payloadBytes,
      now: now,
      minimumRootVersion: minimumRootVersion,
    );
    await envelope.verifyThreshold(
      allowedKeys: doc.rootKeys,
      revokedKeyIds: doc.revokedKeyIds,
      threshold: doc.threshold,
    );
    return doc;
  }

  /// Verifies a Root update against an already trusted [previous] Root.
  ///
  /// If `root_version == previous.rootVersion`, the exact canonical digest MUST
  /// match (rejects conflicting payloads at the same version).
  /// If `root_version > previous.rootVersion`, the new envelope MUST satisfy:
  ///   1. The [previous] root's active root keys & threshold (chain of trust).
  ///   2. The new root's own active root keys & threshold.
  ///   3. Cumulative `revoked_key_ids`, cumulative `revoked_composes`, and
  ///      non-decreasing sequence and protocol floors.
  static Future<RedpillRootDocument> verifyUpdate({
    required List<int> envelopeBytes,
    required RedpillRootDocument previous,
    required DateTime now,
  }) async {
    final envelope = RedpillSignedEnvelope.parse(envelopeBytes);
    final next = validatePayload(
      envelope.payloadBytes,
      now: now,
      minimumRootVersion: previous.rootVersion,
    );
    if (next.rootVersion == previous.rootVersion) {
      if (next.digest != previous.digest) {
        throw const FormatException('root-conflict');
      }
      await envelope.verifyThreshold(
        allowedKeys: previous.rootKeys,
        revokedKeyIds: previous.revokedKeyIds,
        threshold: previous.threshold,
      );
      return next;
    }
    _require(next.rootVersion > previous.rootVersion &&
        next.revokedKeyIds.containsAll(previous.revokedKeyIds) &&
        next.revokedComposes.containsAll(previous.revokedComposes) &&
        next.minimumFeedSequence >= previous.minimumFeedSequence &&
        next.minimumReviewedSequence >= previous.minimumReviewedSequence &&
        next.minimumApprovalSequence >= previous.minimumApprovalSequence &&
        next.minimumClientProtocol >= previous.minimumClientProtocol);
    await envelope.verifyThreshold(
      allowedKeys: previous.rootKeys,
      revokedKeyIds: previous.revokedKeyIds,
      threshold: previous.threshold,
    );
    await envelope.verifyThreshold(
      allowedKeys: next.rootKeys,
      revokedKeyIds: next.revokedKeyIds,
      threshold: next.threshold,
    );
    return next;
  }

  /// Verifies a historical Root document at its own `not_before` timestamp
  /// solely for chaining forward across multiple consecutive Root rotations
  /// (e.g., `v1 -> v2 -> v3`). The final active Root MUST still be verified at
  /// current time [now].
  static Future<RedpillRootDocument> verifyChainStep({
    required List<int> envelopeBytes,
    required RedpillRootDocument previous,
    DateTime? atTime,
  }) async {
    final envelope = RedpillSignedEnvelope.parse(envelopeBytes);
    final raw = decodeRedpillJsonObject(utf8.decode(envelope.payloadBytes));
    final nb = _timestamp(raw['not_before']);
    return verifyUpdate(
      envelopeBytes: envelopeBytes,
      previous: previous,
      now: atTime ?? nb,
    );
  }
}

/// Authenticated upstream gateway release entry in [RedpillFeedDocument].
final class PublishedGatewayRelease {
  PublishedGatewayRelease._parse(
    Map<String, dynamic> value,
    RedpillRootDocument root,
  )   : id = value['id'] as String,
        releaseTag = value['release_tag'] as String,
        origin = value['origin'] as String,
        tlsSpki = value['tls_spki_sha256'] as String,
        appId = value['app_id'] as String,
        composeHash = value['compose_sha256'] as String,
        osImage = value['os_image'] as String,
        osImageHash = value['os_image_sha256'] as String,
        mrTd = value['mrtd'] as String,
        rtmrs = List.unmodifiable((value['rtmr0_2'] as List).cast<String>()),
        kmsCaPublicKey = value['kms_ca_spki'] as String,
        kmsRootPublicKey = value['kms_root_public_key'] as String,
        vcpus = value['vcpus'] as int,
        memoryBytes = value['memory_bytes'] as int,
        images =
            Set.unmodifiable(_stringSet(value['images'], _imageRe.hasMatch)),
        source = value['source'] as String,
        repoCommit = value['repo_commit'] as String,
        launcherImage = value['launcher_image'] as String,
        attestationWorkflow = value['attestation_workflow'] as String,
        attestationDigest = value['attestation_digest'] as String {
    _exactFields(value, const {
      'id',
      'release_tag',
      'origin',
      'tls_spki_sha256',
      'app_id',
      'compose_sha256',
      'os_image',
      'os_image_sha256',
      'production_os',
      'mrtd',
      'rtmr0_2',
      'kms_ca_spki',
      'kms_root_public_key',
      'vcpus',
      'memory_bytes',
      'images',
      'source',
      'repo_commit',
      'launcher_image',
      'attestation_workflow',
      'attestation_digest',
    });
    final approvedOs = root.approvedOsImages[osImageHash];
    _require(_deploymentIdRe.hasMatch(id) &&
        _deploymentIdRe.hasMatch(releaseTag) &&
        origin == root.allowedGatewayOrigin &&
        redpillHex(tlsSpki, 64) &&
        redpillHex(appId, 40) &&
        redpillHex(composeHash, 64) &&
        value['production_os'] == true &&
        approvedOs != null &&
        approvedOs.name == osImage &&
        redpillHex(mrTd, 96) &&
        rtmrs.length == 3 &&
        rtmrs.every((r) => redpillHex(r, 96)) &&
        root.approvedKmsCaSpkis.contains(kmsCaPublicKey) &&
        root.approvedKmsRootKeys.contains(kmsRootPublicKey) &&
        vcpus > 0 &&
        vcpus <= 1024 &&
        memoryBytes > 0 &&
        images.isNotEmpty &&
        _httpsUrl(source) &&
        redpillHex(repoCommit, 40) &&
        _imageRe.hasMatch(launcherImage) &&
        _httpsUrl(attestationWorkflow) &&
        attestationWorkflow.startsWith(
          'https://github.com/Dstack-TEE/private-ai-gateway/.github/workflows/gateway-release.yml@refs/tags/',
        ) &&
        redpillHex(attestationDigest, 64));
  }

  final String id;
  final String releaseTag;
  final String origin;
  final String tlsSpki;
  final String appId;
  final String composeHash;
  final String osImage;
  final String osImageHash;
  final String mrTd;
  final List<String> rtmrs;
  final String kmsCaPublicKey;
  final String kmsRootPublicKey;
  final int vcpus;
  final int memoryBytes;
  final Set<String> images;
  final String source;
  final String repoCommit;
  final String launcherImage;
  final String attestationWorkflow;
  final String attestationDigest;

  bool matchesCompose(String compose) {
    if (redpillSha256(utf8.encode(compose)) != composeHash) return false;
    try {
      final actual = releaseComposeImages(compose);
      return actual.length == images.length && images.containsAll(actual);
    } catch (_) {
      return false;
    }
  }
}

/// Authenticated upstream confidential-model release entry in
/// [RedpillFeedDocument].
final class PublishedModelRelease {
  PublishedModelRelease._parse(
    Map<String, dynamic> value,
    RedpillRootDocument root,
  )   : id = value['id'] as String,
        model = value['model'] as String,
        workload = value['workload'] as String,
        releaseTag = value['release_tag'] as String,
        appId = value['app_id'] as String,
        composeHash = value['compose_sha256'] as String,
        osImage = value['os_image'] as String,
        osImageHash = value['os_image_sha256'] as String,
        kmsCaPublicKey = value['kms_ca_spki'] as String,
        images =
            Set.unmodifiable(_stringSet(value['images'], _imageRe.hasMatch)),
        source = value['source'] as String,
        sourceCommit = value['source_commit'] as String,
        attestationWorkflow = value['attestation_workflow'] as String,
        attestationDigest = value['attestation_digest'] as String {
    _exactFields(value, const {
      'id',
      'model',
      'workload',
      'release_tag',
      'app_id',
      'compose_sha256',
      'os_image',
      'os_image_sha256',
      'production_os',
      'kms_ca_spki',
      'images',
      'source',
      'source_commit',
      'attestation_workflow',
      'attestation_digest',
    });
    final approvedOs = root.approvedOsImages[osImageHash];
    _require(_deploymentIdRe.hasMatch(id) &&
        redpillValidModelId(model) &&
        _deploymentIdRe.hasMatch(workload) &&
        _deploymentIdRe.hasMatch(releaseTag) &&
        redpillHex(appId, 40) &&
        redpillHex(composeHash, 64) &&
        value['production_os'] == true &&
        approvedOs != null &&
        approvedOs.name == osImage &&
        root.approvedKmsCaSpkis.contains(kmsCaPublicKey) &&
        images.isNotEmpty &&
        _httpsUrl(source) &&
        redpillHex(sourceCommit, 40) &&
        _httpsUrl(attestationWorkflow) &&
        attestationWorkflow.startsWith(
          'https://github.com/Phala-Network/confidential-models/.github/workflows/release-publish.yml@refs/tags/',
        ) &&
        redpillHex(attestationDigest, 64));
  }

  final String id;
  final String model;
  final String workload;
  final String releaseTag;
  final String appId;
  final String composeHash;
  final String osImage;
  final String osImageHash;
  final String kmsCaPublicKey;
  final Set<String> images;
  final String source;
  final String sourceCommit;
  final String attestationWorkflow;
  final String attestationDigest;

  bool matchesCompose(String compose) {
    if (redpillSha256(utf8.encode(compose)) != composeHash) return false;
    try {
      final actual = releaseComposeImages(compose);
      return actual.length == images.length && images.containsAll(actual);
    } catch (_) {
      return false;
    }
  }
}

/// Delegated, time-bounded Level 2 published-release feed (`sanctum.redpill.feed/v2`).
///
/// Signed by a narrowly scoped `feed_signer` authorized by [RedpillRootDocument].
/// Cannot widen OS/KMS trust roots, weaken hardware verification, remove
/// cumulative revocations, or confer Level 1 reviewed status.
final class RedpillFeedDocument {
  const RedpillFeedDocument._({
    required this.sequence,
    required this.publishedAt,
    required this.notBefore,
    required this.expiresAt,
    required this.acceptedReleasesSequence,
    required this.digest,
    required this.signerKeyId,
    required this.gateways,
    required this.models,
    required this.revocations,
  });

  final int sequence;
  final DateTime publishedAt;
  final DateTime notBefore;
  final DateTime expiresAt;
  final int acceptedReleasesSequence;
  final String digest;
  final String signerKeyId;
  final List<PublishedGatewayRelease> gateways;
  final List<PublishedModelRelease> models;
  final Set<String> revocations;

  Set<String> get modelIds => models.map((m) => m.model).toSet();

  /// Pair identifiers (`<app_id>:<compose_sha256>`) of all model deployments
  /// published in this feed, used to detect authenticated release removals.
  Set<String> get publishedModelPairs => {
        for (final m in models) '${m.appId}:${m.composeHash}',
      };

  static Future<RedpillFeedDocument> verify({
    required List<int> envelopeBytes,
    required RedpillRootDocument root,
    required DateTime now,
    required int minimumSequence,
  }) async {
    final envelope = RedpillSignedEnvelope.parse(envelopeBytes);
    final signers = await envelope.verifyThreshold(
      allowedKeys: root.feedSigners,
      revokedKeyIds: root.revokedKeyIds,
      threshold: 1,
    );
    return validatePayload(
      envelope.payloadBytes,
      root: root,
      now: now,
      minimumSequence: minimumSequence,
      signerKeyId: signers.first,
    );
  }

  static RedpillFeedDocument validatePayload(
    List<int> payload, {
    required RedpillRootDocument root,
    required DateTime now,
    required int minimumSequence,
    String signerKeyId = 'unsigned',
  }) {
    if (payload.isEmpty || payload.length > redpillFeedMaxBytes) {
      throw const FormatException('feed-size');
    }
    final source = utf8.decode(payload);
    final data = decodeRedpillJsonObject(source);
    _require(canonicalJson(data) == source);
    _exactFields(data, const {
      'schema',
      'sequence',
      'published_at',
      'not_before',
      'expires_at',
      'accepted_releases_sequence',
      'gateways',
      'models',
      'revocations',
    });
    _require(data['schema'] == redpillFeedSchema);
    final sequence = data['sequence'];
    final effectiveMin = minimumSequence > root.minimumFeedSequence
        ? minimumSequence
        : root.minimumFeedSequence;
    _require(sequence is int &&
        sequence >= effectiveMin &&
        sequence >= 1 &&
        sequence <= 9007199254740991);
    final publishedAt = _timestamp(data['published_at']);
    final notBefore = _timestamp(data['not_before']);
    final expiresAt = _timestamp(data['expires_at']);
    _require(!now.isBefore(notBefore) &&
        now.isBefore(expiresAt) &&
        !publishedAt.isAfter(expiresAt) &&
        expiresAt.difference(notBefore) <= redpillMaxFeedValidity);

    final acceptedSeq = data['accepted_releases_sequence'];
    _require(acceptedSeq is int &&
        acceptedSeq >= 1 &&
        acceptedSeq <= 9007199254740991);

    final revocations = _stringSet(
      data['revocations'],
      (s) => redpillHex(s, 64),
    );
    final allRevocations = <String>{...revocations, ...root.revokedComposes};

    final rawGateways = data['gateways'];
    final rawModels = data['models'];
    _require(rawGateways is List && rawGateways.length <= 16);
    _require(rawModels is List && rawModels.length <= 256);

    final ids = <String>{};
    final gateways = <PublishedGatewayRelease>[];
    for (final item in rawGateways as List) {
      if (item is! Map<String, dynamic>) {
        throw const FormatException('feed-gateway');
      }
      final gw = PublishedGatewayRelease._parse(item, root);
      _require(ids.add(gw.id) && !allRevocations.contains(gw.composeHash));
      gateways.add(gw);
    }

    final models = <PublishedModelRelease>[];
    for (final item in rawModels as List) {
      if (item is! Map<String, dynamic>) {
        throw const FormatException('feed-model');
      }
      final model = PublishedModelRelease._parse(item, root);
      _require(
          ids.add(model.id) && !allRevocations.contains(model.composeHash));
      models.add(model);
    }

    return RedpillFeedDocument._(
      sequence: sequence as int,
      publishedAt: publishedAt,
      notBefore: notBefore,
      expiresAt: expiresAt,
      acceptedReleasesSequence: acceptedSeq as int,
      digest: redpillSha256(payload),
      signerKeyId: signerKeyId,
      gateways: List.unmodifiable(gateways),
      models: List.unmodifiable(models),
      revocations: Set.unmodifiable(revocations),
    );
  }
}

/// Independently approved gateway deployment inventory entry inside
/// [RedpillDeploymentApprovalDocument].
///
/// Binds exact gateway identity, measurements, immutable images, provenance,
/// origin, TLS SPKI, and telemetry/egress classification to an offline
/// independent approval authority separate from routine CI feed signing (H2/M3).
final class ApprovedGatewayInventoryEntry {
  ApprovedGatewayInventoryEntry._parse(
    Map<String, dynamic> value,
    RedpillRootDocument root,
  )   : role = value['role'] as String,
        releaseTag = value['release_tag'] as String,
        origin = value['origin'] as String,
        tlsSpki = value['tls_spki_sha256'] as String,
        appId = value['app_id'] as String,
        composeHash = value['compose_sha256'] as String,
        osImage = value['os_image'] as String,
        osImageHash = value['os_image_sha256'] as String,
        mrTd = value['mrtd'] as String,
        rtmrs = List.unmodifiable((value['rtmr0_2'] as List).cast<String>()),
        kmsCaPublicKey = value['kms_ca_spki'] as String,
        kmsRootPublicKey = value['kms_root_public_key'] as String,
        vcpus = value['vcpus'] as int,
        memoryBytes = value['memory_bytes'] as int,
        images =
            Set.unmodifiable(_stringSet(value['images'], _imageRe.hasMatch)),
        source = value['source'] as String,
        repoCommit = value['repo_commit'] as String,
        launcherImage = value['launcher_image'] as String,
        attestationWorkflow = value['attestation_workflow'] as String,
        attestationDigest = value['attestation_digest'] as String,
        telemetryPolicy =
            RedpillTelemetryPolicy.tryParse(value['telemetry_policy']) ??
                (throw const FormatException('approval-telemetry-policy')),
        telemetryProfileSha256 = value['telemetry_profile_sha256'] as String? {
    const requiredKeys = {
      'role',
      'release_tag',
      'origin',
      'tls_spki_sha256',
      'app_id',
      'compose_sha256',
      'os_image',
      'os_image_sha256',
      'production_os',
      'mrtd',
      'rtmr0_2',
      'kms_ca_spki',
      'kms_root_public_key',
      'vcpus',
      'memory_bytes',
      'images',
      'source',
      'repo_commit',
      'launcher_image',
      'attestation_workflow',
      'attestation_digest',
      'telemetry_policy',
    };
    const optionalKeys = {'telemetry_profile_sha256'};
    _require(value.keys.every(
      (k) => requiredKeys.contains(k) || optionalKeys.contains(k),
    ));
    _require(requiredKeys.every(value.containsKey));
    final approvedOs = root.approvedOsImages[osImageHash];
    _require(role == 'gateway' &&
        _deploymentIdRe.hasMatch(releaseTag) &&
        origin == root.allowedGatewayOrigin &&
        redpillHex(tlsSpki, 64) &&
        redpillHex(appId, 40) &&
        redpillHex(composeHash, 64) &&
        value['production_os'] == true &&
        approvedOs != null &&
        approvedOs.name == osImage &&
        redpillHex(mrTd, 96) &&
        rtmrs.length == 3 &&
        rtmrs.every((r) => redpillHex(r, 96)) &&
        root.approvedKmsCaSpkis.contains(kmsCaPublicKey) &&
        root.approvedKmsRootKeys.contains(kmsRootPublicKey) &&
        vcpus > 0 &&
        vcpus <= 1024 &&
        memoryBytes > 0 &&
        images.isNotEmpty &&
        _httpsUrl(source) &&
        redpillHex(repoCommit, 40) &&
        _imageRe.hasMatch(launcherImage) &&
        _httpsUrl(attestationWorkflow) &&
        attestationWorkflow ==
            'https://github.com/Dstack-TEE/private-ai-gateway/.github/workflows/gateway-release.yml@refs/tags/$releaseTag' &&
        redpillHex(attestationDigest, 64) &&
        (telemetryProfileSha256 == null ||
            redpillHex(telemetryProfileSha256, 64)));
  }

  final String role;
  final String releaseTag;
  final String origin;
  final String tlsSpki;
  final String appId;
  final String composeHash;
  final String osImage;
  final String osImageHash;
  final String mrTd;
  final List<String> rtmrs;
  final String kmsCaPublicKey;
  final String kmsRootPublicKey;
  final int vcpus;
  final int memoryBytes;
  final Set<String> images;
  final String source;
  final String repoCommit;
  final String launcherImage;
  final String attestationWorkflow;
  final String attestationDigest;
  final RedpillTelemetryPolicy telemetryPolicy;
  final String? telemetryProfileSha256;

  bool matchesPublished(PublishedGatewayRelease gw) =>
      role == 'gateway' &&
      releaseTag == gw.releaseTag &&
      origin == gw.origin &&
      tlsSpki == gw.tlsSpki &&
      appId == gw.appId &&
      composeHash == gw.composeHash &&
      osImage == gw.osImage &&
      osImageHash == gw.osImageHash &&
      mrTd == gw.mrTd &&
      rtmrs[0] == gw.rtmrs[0] &&
      rtmrs[1] == gw.rtmrs[1] &&
      rtmrs[2] == gw.rtmrs[2] &&
      kmsCaPublicKey == gw.kmsCaPublicKey &&
      kmsRootPublicKey == gw.kmsRootPublicKey &&
      vcpus == gw.vcpus &&
      memoryBytes == gw.memoryBytes &&
      images.length == gw.images.length &&
      images.containsAll(gw.images) &&
      source == gw.source &&
      repoCommit == gw.repoCommit &&
      launcherImage == gw.launcherImage &&
      attestationWorkflow == gw.attestationWorkflow &&
      attestationDigest == gw.attestationDigest;

  bool matchesComposeProfile(String compose) {
    if (redpillSha256(utf8.encode(compose)) != composeHash) return false;
    final expectedProfile = telemetryProfileSha256;
    if (expectedProfile == null) return true;
    try {
      final profile = RedpillComposeSecurityProfile.analyze(compose);
      return profile.profileSha256 == expectedProfile;
    } catch (_) {
      return false;
    }
  }
}

/// Independently approved model deployment inventory entry inside
/// [RedpillDeploymentApprovalDocument].
final class ApprovedModelInventoryEntry {
  ApprovedModelInventoryEntry._parse(
    Map<String, dynamic> value,
    RedpillRootDocument root,
  )   : role = value['role'] as String,
        model = value['model'] as String,
        workload = value['workload'] as String,
        releaseTag = value['release_tag'] as String,
        appId = value['app_id'] as String,
        composeHash = value['compose_sha256'] as String,
        osImage = value['os_image'] as String,
        osImageHash = value['os_image_sha256'] as String,
        kmsCaPublicKey = value['kms_ca_spki'] as String,
        images =
            Set.unmodifiable(_stringSet(value['images'], _imageRe.hasMatch)),
        source = value['source'] as String,
        sourceCommit = value['source_commit'] as String,
        attestationWorkflow = value['attestation_workflow'] as String,
        attestationDigest = value['attestation_digest'] as String,
        telemetryPolicy =
            RedpillTelemetryPolicy.tryParse(value['telemetry_policy']) ??
                (throw const FormatException('approval-telemetry-policy')),
        telemetryProfileSha256 = value['telemetry_profile_sha256'] as String? {
    const requiredKeys = {
      'role',
      'model',
      'workload',
      'release_tag',
      'app_id',
      'compose_sha256',
      'os_image',
      'os_image_sha256',
      'production_os',
      'kms_ca_spki',
      'images',
      'source',
      'source_commit',
      'attestation_workflow',
      'attestation_digest',
      'telemetry_policy',
    };
    const optionalKeys = {'telemetry_profile_sha256'};
    _require(value.keys.every(
      (k) => requiredKeys.contains(k) || optionalKeys.contains(k),
    ));
    _require(requiredKeys.every(value.containsKey));
    final approvedOs = root.approvedOsImages[osImageHash];
    _require(role == 'model' &&
        redpillValidModelId(model) &&
        _deploymentIdRe.hasMatch(workload) &&
        _deploymentIdRe.hasMatch(releaseTag) &&
        redpillHex(appId, 40) &&
        redpillHex(composeHash, 64) &&
        value['production_os'] == true &&
        approvedOs != null &&
        approvedOs.name == osImage &&
        root.approvedKmsCaSpkis.contains(kmsCaPublicKey) &&
        images.isNotEmpty &&
        _httpsUrl(source) &&
        redpillHex(sourceCommit, 40) &&
        _httpsUrl(attestationWorkflow) &&
        attestationWorkflow ==
            'https://github.com/Phala-Network/confidential-models/.github/workflows/release-publish.yml@refs/tags/$releaseTag' &&
        redpillHex(attestationDigest, 64) &&
        (telemetryProfileSha256 == null ||
            redpillHex(telemetryProfileSha256, 64)));
  }

  final String role;
  final String model;
  final String workload;
  final String releaseTag;
  final String appId;
  final String composeHash;
  final String osImage;
  final String osImageHash;
  final String kmsCaPublicKey;
  final Set<String> images;
  final String source;
  final String sourceCommit;
  final String attestationWorkflow;
  final String attestationDigest;
  final RedpillTelemetryPolicy telemetryPolicy;
  final String? telemetryProfileSha256;

  bool matchesPublished(PublishedModelRelease m) =>
      role == 'model' &&
      model == m.model &&
      workload == m.workload &&
      releaseTag == m.releaseTag &&
      appId == m.appId &&
      composeHash == m.composeHash &&
      osImage == m.osImage &&
      osImageHash == m.osImageHash &&
      kmsCaPublicKey == m.kmsCaPublicKey &&
      images.length == m.images.length &&
      images.containsAll(m.images) &&
      source == m.source &&
      sourceCommit == m.sourceCommit &&
      attestationWorkflow == m.attestationWorkflow &&
      attestationDigest == m.attestationDigest;

  bool matchesComposeProfile(String compose) {
    if (redpillSha256(utf8.encode(compose)) != composeHash) return false;
    final expectedProfile = telemetryProfileSha256;
    if (expectedProfile == null) return true;
    try {
      final profile = RedpillComposeSecurityProfile.analyze(compose);
      return profile.profileSha256 == expectedProfile;
    } catch (_) {
      return false;
    }
  }
}

/// Independently signed deployment inventory approval (`sanctum.redpill.approval/v1`).
///
/// Signed offline by Root's `effectiveApprovalSigners` (strictly disjoint from
/// the online CI `feed_signers`). Required for every Level 2 gateway and model
/// deployment so a compromised online feed signing key cannot independently
/// authorize new software to receive plaintext (H2/M3).
///
/// Routine renewal of an unchanged authorized inventory in `feed.json` succeeds
/// without re-signing `approval.json` while `approval.json` remains valid and
/// bound to the active Root trust context.
final class RedpillDeploymentApprovalDocument {
  const RedpillDeploymentApprovalDocument._({
    required this.sequence,
    required this.publishedAt,
    required this.notBefore,
    required this.expiresAt,
    required this.rootVersion,
    required this.rootDigest,
    required this.allowedGatewayOrigin,
    required this.digest,
    required this.signerKeyIds,
    required this.gateways,
    required this.models,
    required this.revocations,
  });

  final int sequence;
  final DateTime publishedAt;
  final DateTime notBefore;
  final DateTime expiresAt;
  final int rootVersion;
  final String rootDigest;
  final String allowedGatewayOrigin;
  final String digest;
  final Set<String> signerKeyIds;
  final List<ApprovedGatewayInventoryEntry> gateways;
  final List<ApprovedModelInventoryEntry> models;
  final Set<String> revocations;

  ApprovedGatewayInventoryEntry? matchPublishedGateway(
    PublishedGatewayRelease gw,
  ) {
    if (revocations.contains(gw.composeHash)) return null;
    for (final entry in gateways) {
      if (entry.matchesPublished(gw)) return entry;
    }
    return null;
  }

  ApprovedModelInventoryEntry? matchPublishedModel(PublishedModelRelease m) {
    if (revocations.contains(m.composeHash)) return null;
    for (final entry in models) {
      if (entry.matchesPublished(m)) return entry;
    }
    return null;
  }

  static Future<RedpillDeploymentApprovalDocument> verify({
    required List<int> envelopeBytes,
    required RedpillRootDocument root,
    required DateTime now,
    required int minimumSequence,
  }) async {
    final envelope = RedpillSignedEnvelope.parse(envelopeBytes);
    final allowed = root.effectiveApprovalSigners;
    // Belt-and-suspenders: never permit a feed signer to satisfy approval.
    final feedPubs = root.feedSigners.values.map((k) => k.publicKeyHex).toSet();
    final filteredAllowed = <String, RedpillSignerKey>{
      for (final entry in allowed.entries)
        if (!feedPubs.contains(entry.value.publicKeyHex))
          entry.key: entry.value,
    };
    final signers = await envelope.verifyThreshold(
      allowedKeys: filteredAllowed,
      revokedKeyIds: root.revokedKeyIds,
      threshold: root.effectiveApprovalThreshold,
    );
    return validatePayload(
      envelope.payloadBytes,
      root: root,
      now: now,
      minimumSequence: minimumSequence,
      signerKeyIds: signers,
    );
  }

  static RedpillDeploymentApprovalDocument validatePayload(
    List<int> payload, {
    required RedpillRootDocument root,
    required DateTime now,
    required int minimumSequence,
    Set<String> signerKeyIds = const {'unsigned'},
  }) {
    if (payload.isEmpty || payload.length > redpillFeedMaxBytes) {
      throw const FormatException('approval-size');
    }
    final source = utf8.decode(payload);
    final data = decodeRedpillJsonObject(source);
    _require(canonicalJson(data) == source);
    _exactFields(data, const {
      'schema',
      'sequence',
      'published_at',
      'not_before',
      'expires_at',
      'trust_context',
      'gateways',
      'models',
      'revocations',
    });
    _require(data['schema'] == redpillApprovalSchema);
    final sequence = data['sequence'];
    final effectiveMin = minimumSequence > root.minimumApprovalSequence
        ? minimumSequence
        : root.minimumApprovalSequence;
    _require(sequence is int &&
        sequence >= effectiveMin &&
        sequence >= 1 &&
        sequence <= 9007199254740991);
    final publishedAt = _timestamp(data['published_at']);
    final notBefore = _timestamp(data['not_before']);
    final expiresAt = _timestamp(data['expires_at']);
    _require(!now.isBefore(notBefore) &&
        now.isBefore(expiresAt) &&
        !publishedAt.isAfter(expiresAt) &&
        expiresAt.difference(notBefore) <= redpillMaxApprovalValidity);

    final tc = data['trust_context'];
    if (tc is! Map<String, dynamic>) {
      throw const FormatException('approval-trust-context');
    }
    _exactFields(tc, const {
      'root_version',
      'root_digest',
      'allowed_gateway_origin',
    });
    final rootVersion = tc['root_version'];
    final rootDigest = tc['root_digest'];
    final gwOrigin = tc['allowed_gateway_origin'];
    _require(rootVersion == root.rootVersion &&
        rootDigest == root.digest &&
        gwOrigin == root.allowedGatewayOrigin);

    final revocations = _stringSet(
      data['revocations'],
      (s) => redpillHex(s, 64),
    );
    final allRevocations = <String>{...revocations, ...root.revokedComposes};

    final rawGateways = data['gateways'];
    final rawModels = data['models'];
    _require(rawGateways is List && rawGateways.length <= 16);
    _require(rawModels is List && rawModels.length <= 256);

    final gwKeys = <String>{};
    final gateways = <ApprovedGatewayInventoryEntry>[];
    for (final item in rawGateways as List) {
      if (item is! Map<String, dynamic>) {
        throw const FormatException('approval-gateway');
      }
      final gw = ApprovedGatewayInventoryEntry._parse(item, root);
      final uniqueKey = '${gw.appId}:${gw.composeHash}:${gw.tlsSpki}';
      _require(
          gwKeys.add(uniqueKey) && !allRevocations.contains(gw.composeHash));
      gateways.add(gw);
    }

    final modelKeys = <String>{};
    final models = <ApprovedModelInventoryEntry>[];
    for (final item in rawModels as List) {
      if (item is! Map<String, dynamic>) {
        throw const FormatException('approval-model');
      }
      final model = ApprovedModelInventoryEntry._parse(item, root);
      final uniqueKey = '${model.model}:${model.appId}:${model.composeHash}';
      _require(
        modelKeys.add(uniqueKey) && !allRevocations.contains(model.composeHash),
      );
      models.add(model);
    }

    return RedpillDeploymentApprovalDocument._(
      sequence: sequence as int,
      publishedAt: publishedAt,
      notBefore: notBefore,
      expiresAt: expiresAt,
      rootVersion: rootVersion as int,
      rootDigest: rootDigest as String,
      allowedGatewayOrigin: gwOrigin as String,
      digest: redpillSha256(payload),
      signerKeyIds: Set.unmodifiable(signerKeyIds),
      gateways: List.unmodifiable(gateways),
      models: List.unmodifiable(models),
      revocations: Set.unmodifiable(revocations),
    );
  }
}

/// Authoritative anti-rollback, conflict-detection, cumulative-revocation, and
/// release-removal checkpoint persisted inside the durable atomic security
/// state snapshot.
final class RedpillReleaseCheckpoint {
  const RedpillReleaseCheckpoint({
    required this.rootVersion,
    required this.rootDigest,
    required this.revokedKeyIds,
    this.approvalSequence = 0,
    this.approvalDigest,
    this.approvalRevocations = const {},
    required this.reviewedSequence,
    required this.reviewedDigest,
    required this.reviewedRevocations,
    required this.feedSequence,
    required this.feedDigest,
    required this.feedPublishedAt,
    required this.acceptedReleasesSequence,
    this.feedRevocations = const {},
    required this.revocations,
    required this.historicalModelPairs,
  });

  final int rootVersion;
  final String? rootDigest;
  final Set<String> revokedKeyIds;
  final int approvalSequence;
  final String? approvalDigest;
  final Set<String> approvalRevocations;
  final int reviewedSequence;
  final String? reviewedDigest;
  final Set<String> reviewedRevocations;
  final int feedSequence;
  final String? feedDigest;
  final int feedPublishedAt;
  final int acceptedReleasesSequence;
  final Set<String> feedRevocations;
  final Set<String> revocations;
  final Set<String> historicalModelPairs;

  String toCanonicalJson() {
    final revKeys = revokedKeyIds.toList()..sort();
    final approvalRevs = approvalRevocations.toList()..sort();
    final reviewedRevs = reviewedRevocations.toList()..sort();
    final feedRevs = feedRevocations.toList()..sort();
    final revs = revocations.toList()..sort();
    final pairs = historicalModelPairs.toList()..sort();
    return canonicalJson({
      'root_version': rootVersion,
      'root_digest': rootDigest,
      'revoked_key_ids': revKeys,
      'approval_sequence': approvalSequence,
      'approval_digest': approvalDigest,
      'approval_revocations': approvalRevs,
      'reviewed_sequence': reviewedSequence,
      'reviewed_digest': reviewedDigest,
      'reviewed_revocations': reviewedRevs,
      'feed_sequence': feedSequence,
      'feed_digest': feedDigest,
      'feed_published_at': feedPublishedAt,
      'accepted_releases_sequence': acceptedReleasesSequence,
      'feed_revocations': feedRevs,
      'revocations': revs,
      'historical_model_pairs': pairs,
    });
  }

  static RedpillReleaseCheckpoint parse(String raw) {
    if (raw.isEmpty || raw.length > redpillFeedMaxBytes) {
      throw const FormatException('release-checkpoint');
    }
    final map = decodeRedpillJsonObject(raw);
    const requiredFields = {
      'root_version',
      'root_digest',
      'revoked_key_ids',
      'reviewed_sequence',
      'reviewed_digest',
      'reviewed_revocations',
      'feed_sequence',
      'feed_digest',
      'feed_published_at',
      'accepted_releases_sequence',
      'revocations',
      'historical_model_pairs',
    };
    const optionalFields = {
      'approval_sequence',
      'approval_digest',
      'approval_revocations',
      'feed_revocations',
    };
    _require(map.keys.every(
      (k) => requiredFields.contains(k) || optionalFields.contains(k),
    ));
    _require(requiredFields.every(map.containsKey));
    final rootVersion = map['root_version'];
    final rootDigest = map['root_digest'];
    final approvalSequence =
        map.containsKey('approval_sequence') ? map['approval_sequence'] : 0;
    final approvalDigest = map['approval_digest'];
    final reviewedSequence = map['reviewed_sequence'];
    final reviewedDigest = map['reviewed_digest'];
    final feedSequence = map['feed_sequence'];
    final feedDigest = map['feed_digest'];
    final feedPublishedAt = map['feed_published_at'];
    final acceptedSeq = map['accepted_releases_sequence'];
    _require(rootVersion is int && rootVersion >= 0);
    _require(rootDigest == null || redpillHex(rootDigest, 64));
    _require(approvalSequence is int && approvalSequence >= 0);
    _require(approvalDigest == null || redpillHex(approvalDigest, 64));
    _require(reviewedSequence is int && reviewedSequence >= 0);
    _require(reviewedDigest == null || redpillHex(reviewedDigest, 64));
    _require(feedSequence is int && feedSequence >= 0);
    _require(feedDigest == null || redpillHex(feedDigest, 64));
    _require(feedPublishedAt is int && feedPublishedAt >= 0);
    _require(acceptedSeq is int && acceptedSeq >= 0);
    final approvalRevs = map.containsKey('approval_revocations')
        ? _stringSet(map['approval_revocations'], (s) => redpillHex(s, 64))
        : const <String>{};
    final reviewedRevs =
        _stringSet(map['reviewed_revocations'], (s) => redpillHex(s, 64));
    final allRevs = _stringSet(map['revocations'], (s) => redpillHex(s, 64));
    final feedRevs = map.containsKey('feed_revocations')
        ? _stringSet(map['feed_revocations'], (s) => redpillHex(s, 64))
        : allRevs.difference(reviewedRevs).difference(approvalRevs);
    return RedpillReleaseCheckpoint(
      rootVersion: rootVersion as int,
      rootDigest: rootDigest as String?,
      revokedKeyIds: Set.unmodifiable(
        _stringSet(map['revoked_key_ids'], _keyIdRe.hasMatch),
      ),
      approvalSequence: approvalSequence as int,
      approvalDigest: approvalDigest as String?,
      approvalRevocations: Set.unmodifiable(approvalRevs),
      reviewedSequence: reviewedSequence as int,
      reviewedDigest: reviewedDigest as String?,
      reviewedRevocations: Set.unmodifiable(reviewedRevs),
      feedSequence: feedSequence as int,
      feedDigest: feedDigest as String?,
      feedPublishedAt: feedPublishedAt as int,
      acceptedReleasesSequence: acceptedSeq as int,
      feedRevocations: Set.unmodifiable(feedRevs),
      revocations: Set.unmodifiable(allRevs),
      historicalModelPairs: Set.unmodifiable(
        _stringSet(
          map['historical_model_pairs'],
          (s) => RegExp(r'^[0-9a-f]{40}:[0-9a-f]{64}$').hasMatch(s),
        ),
      ),
    );
  }

  /// Advances the checkpoint atomically, rejecting any sequence rollback,
  /// timestamp regression, conflicting payload at the same sequence, or
  /// dropped revocation.
  static RedpillReleaseCheckpoint advance({
    required RedpillReleaseCheckpoint? previous,
    RedpillRootDocument? root,
    RedpillDeploymentApprovalDocument? approval,
    RedpillFeedDocument? feed,
    ReleaseManifest? reviewed,
  }) {
    var rootVersion = previous?.rootVersion ?? 0;
    var rootDigest = previous?.rootDigest;
    final revokedKeyIds = <String>{...?previous?.revokedKeyIds};
    var approvalSequence = previous?.approvalSequence ?? 0;
    var approvalDigest = previous?.approvalDigest;
    final approvalRevocations = <String>{...?previous?.approvalRevocations};
    var reviewedSequence = previous?.reviewedSequence ?? 0;
    var reviewedDigest = previous?.reviewedDigest;
    final reviewedRevocations = <String>{...?previous?.reviewedRevocations};
    var feedSequence = previous?.feedSequence ?? 0;
    var feedDigest = previous?.feedDigest;
    var feedPublishedAt = previous?.feedPublishedAt ?? 0;
    var acceptedSeq = previous?.acceptedReleasesSequence ?? 0;
    final feedRevocations = <String>{...?previous?.feedRevocations};
    final revocations = <String>{...?previous?.revocations};
    final historicalPairs = <String>{...?previous?.historicalModelPairs};

    if (root != null) {
      if (root.rootVersion < rootVersion) {
        throw const FormatException('root-rollback');
      }
      if (root.rootVersion == rootVersion &&
          rootDigest != null &&
          root.digest != rootDigest) {
        throw const FormatException('root-conflict');
      }
      if (!root.revokedKeyIds.containsAll(revokedKeyIds)) {
        throw const FormatException('root-revocation-rollback');
      }
      rootVersion = root.rootVersion;
      rootDigest = root.digest;
      revokedKeyIds.addAll(root.revokedKeyIds);
      revocations.addAll(root.revokedComposes);
    }

    if (approval != null) {
      if (approval.sequence < approvalSequence) {
        throw const FormatException('approval-rollback');
      }
      if (approval.sequence == approvalSequence &&
          approvalDigest != null &&
          approval.digest != approvalDigest) {
        throw const FormatException('approval-conflict');
      }
      if (!approval.revocations.containsAll(approvalRevocations)) {
        throw const FormatException('approval-revocation-rollback');
      }
      approvalSequence = approval.sequence;
      approvalDigest = approval.digest;
      approvalRevocations.addAll(approval.revocations);
      revocations.addAll(approval.revocations);
    }

    if (reviewed != null) {
      if (reviewed.sequence < reviewedSequence) {
        throw const FormatException('reviewed-rollback');
      }
      if (reviewed.sequence == reviewedSequence &&
          reviewedDigest != null &&
          reviewed.digest != reviewedDigest) {
        throw const FormatException('reviewed-conflict');
      }
      if (!reviewed.revocations.containsAll(reviewedRevocations)) {
        throw const FormatException('reviewed-revocation-rollback');
      }
      reviewedSequence = reviewed.sequence;
      reviewedDigest = reviewed.digest;
      reviewedRevocations.addAll(reviewed.revocations);
      revocations.addAll(reviewed.revocations);
    }

    if (feed != null) {
      if (feed.sequence < feedSequence) {
        throw const FormatException('feed-rollback');
      }
      if (feed.sequence == feedSequence &&
          feedDigest != null &&
          feed.digest != feedDigest) {
        throw const FormatException('feed-conflict');
      }
      final pubSeconds = feed.publishedAt.millisecondsSinceEpoch ~/ 1000;
      if (pubSeconds < feedPublishedAt) {
        throw const FormatException('feed-timestamp-rollback');
      }
      if (feed.acceptedReleasesSequence < acceptedSeq) {
        throw const FormatException('accepted-releases-rollback');
      }
      if (!feed.revocations.containsAll(feedRevocations)) {
        throw const FormatException('feed-revocation-rollback');
      }
      feedSequence = feed.sequence;
      feedDigest = feed.digest;
      feedPublishedAt = pubSeconds;
      acceptedSeq = feed.acceptedReleasesSequence;
      feedRevocations.addAll(feed.revocations);
      revocations.addAll(feed.revocations);
      historicalPairs.addAll(feed.publishedModelPairs);
    }

    return RedpillReleaseCheckpoint(
      rootVersion: rootVersion,
      rootDigest: rootDigest,
      revokedKeyIds: Set.unmodifiable(revokedKeyIds),
      approvalSequence: approvalSequence,
      approvalDigest: approvalDigest,
      approvalRevocations: Set.unmodifiable(approvalRevocations),
      reviewedSequence: reviewedSequence,
      reviewedDigest: reviewedDigest,
      reviewedRevocations: Set.unmodifiable(reviewedRevocations),
      feedSequence: feedSequence,
      feedDigest: feedDigest,
      feedPublishedAt: feedPublishedAt,
      acceptedReleasesSequence: acceptedSeq,
      feedRevocations: Set.unmodifiable(feedRevocations),
      revocations: Set.unmodifiable(revocations),
      historicalModelPairs: Set.unmodifiable(historicalPairs),
    );
  }
}

/// Complete, versioned, self-verifying security state generation persisted
/// atomically as a single authenticated snapshot (M1 / L4).
///
/// Captures the authoritative checkpoint, the full verified Root rotation chain
/// from bootstrap up to the active Root, cached signed envelopes (`approval`,
/// `feed`, `reviewed`), last check timestamp, monotonic generation counter, and
/// a canonical integrity digest.
final class RedpillSecurityStateSnapshot {
  const RedpillSecurityStateSnapshot({
    required this.generation,
    required this.checkpoint,
    required this.rootChainB64,
    this.cachedApprovalB64,
    this.cachedFeedB64,
    this.cachedReviewedB64,
    this.lastCheckMs,
  });

  final int generation;
  final RedpillReleaseCheckpoint checkpoint;
  final List<String> rootChainB64;
  final String? cachedApprovalB64;
  final String? cachedFeedB64;
  final String? cachedReviewedB64;
  final int? lastCheckMs;

  static const int maxSnapshotBytes = 2 * 1024 * 1024;
  static const int maxRootChainLength = 64;

  Map<String, dynamic> _bodyMap() => <String, dynamic>{
        'schema': redpillStateSnapshotSchema,
        'generation': generation,
        'checkpoint': decodeRedpillJsonObject(checkpoint.toCanonicalJson()),
        'root_chain_b64': rootChainB64,
        'cached_approval_b64': cachedApprovalB64,
        'cached_feed_b64': cachedFeedB64,
        'cached_reviewed_b64': cachedReviewedB64,
        'last_check_ms': lastCheckMs,
      };

  String toCanonicalJson() {
    final body = _bodyMap();
    final digest = redpillSha256(utf8.encode(canonicalJson(body)));
    return canonicalJson({
      ...body,
      'state_digest': digest,
    });
  }

  static RedpillSecurityStateSnapshot parse(String raw) {
    if (raw.isEmpty || raw.length > maxSnapshotBytes) {
      throw const FormatException('state-snapshot-size');
    }
    final map = decodeRedpillJsonObject(raw);
    _exactFields(map, const {
      'schema',
      'generation',
      'checkpoint',
      'root_chain_b64',
      'cached_approval_b64',
      'cached_feed_b64',
      'cached_reviewed_b64',
      'last_check_ms',
      'state_digest',
    });
    _require(map['schema'] == redpillStateSnapshotSchema);
    final stateDigest = map['state_digest'];
    _require(redpillHex(stateDigest, 64));
    final body = Map<String, dynamic>.from(map)..remove('state_digest');
    final computed = redpillSha256(utf8.encode(canonicalJson(body)));
    if (computed != stateDigest) {
      throw const FormatException('state-snapshot-digest');
    }
    final generation = map['generation'];
    _require(generation is int && generation >= 1);
    final rawCp = map['checkpoint'];
    if (rawCp is! Map<String, dynamic>) {
      throw const FormatException('state-snapshot-checkpoint');
    }
    final checkpoint = RedpillReleaseCheckpoint.parse(canonicalJson(rawCp));
    final rawChain = map['root_chain_b64'];
    if (rawChain is! List || rawChain.length > maxRootChainLength) {
      throw const FormatException('state-snapshot-root-chain');
    }
    final chain = <String>[];
    for (final item in rawChain) {
      if (item is! String || item.isEmpty) {
        throw const FormatException('state-snapshot-root-chain');
      }
      base64Decode(item);
      chain.add(item);
    }
    String? optionalB64(Object? v) {
      if (v == null) return null;
      if (v is! String || v.isEmpty) {
        throw const FormatException('state-snapshot-envelope');
      }
      base64Decode(v);
      return v;
    }

    final approvalB64 = optionalB64(map['cached_approval_b64']);
    final feedB64 = optionalB64(map['cached_feed_b64']);
    final reviewedB64 = optionalB64(map['cached_reviewed_b64']);
    final lastCheckMs = map['last_check_ms'];
    _require(lastCheckMs == null || (lastCheckMs is int && lastCheckMs >= 0));

    return RedpillSecurityStateSnapshot(
      generation: generation as int,
      checkpoint: checkpoint,
      rootChainB64: List<String>.unmodifiable(chain),
      cachedApprovalB64: approvalB64,
      cachedFeedB64: feedB64,
      cachedReviewedB64: reviewedB64,
      lastCheckMs: lastCheckMs as int?,
    );
  }
}

Map<String, RedpillSignerKey> _parseKeyList(
  Object? raw, {
  required bool allowEmpty,
}) {
  if (raw is! List) throw const FormatException('root-keys');
  if (!allowEmpty && raw.isEmpty) throw const FormatException('root-keys');
  if (raw.length > 32) throw const FormatException('root-keys');
  final map = <String, RedpillSignerKey>{};
  for (final item in raw) {
    if (item is! Map<String, dynamic>) throw const FormatException('root-keys');
    final key = RedpillSignerKey.parse(item);
    if (map.containsKey(key.keyId)) throw const FormatException('root-keys');
    map[key.keyId] = key;
  }
  return map;
}

void _exactFields(Map<String, dynamic> data, Set<String> keys) {
  _require(data.length == keys.length && keys.containsAll(data.keys));
}

DateTime _timestamp(Object? value) {
  _require(value is int && value >= 0 && value <= 253402300799);
  return DateTime.fromMillisecondsSinceEpoch(
    (value as int) * 1000,
    isUtc: true,
  );
}

Set<String> _stringSet(Object? value, bool Function(String) check) {
  if (value is! List) throw const FormatException('release-list');
  final result = <String>{};
  for (final item in value) {
    if (item is! String || !check(item) || !result.add(item)) {
      throw const FormatException('release-list');
    }
  }
  return result;
}

bool _httpsUrl(Object? value) {
  if (value is! String || value.length > 1024) return false;
  final uri = Uri.tryParse(value);
  return uri != null &&
      uri.scheme == 'https' &&
      uri.host.isNotEmpty &&
      uri.userInfo.isEmpty;
}

void _require(bool condition) {
  if (!condition) throw const FormatException('release-feed');
}
