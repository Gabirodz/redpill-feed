import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart';
import 'package:yaml/yaml.dart';

import 'redpill_canonical_json.dart';

const redpillManifestSchema = 'sanctum.redpill.releases/v1';
const redpillGatewayRevision = '67ff28169a1c4605f7d5818985503d4d288d6580';
const redpillManifestMaxBytes = 256 * 1024;

final _id = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$');
final _image = RegExp(
  r'^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$',
);

bool redpillHex(Object? value, int length) =>
    value is String &&
    value.length == length &&
    RegExp(r'^[0-9a-f]+$').hasMatch(value);

bool redpillHttpsOrigin(Object? value) {
  if (value is! String || !RegExp(r'^https://[a-z0-9.-]+$').hasMatch(value)) {
    return false;
  }
  final uri = Uri.tryParse(value);
  return uri != null &&
      uri.host.contains('.') &&
      !uri.host.endsWith('.') &&
      !uri.host.contains('..');
}

String redpillSha256(List<int> bytes) => sha256.convert(bytes).toString();

/// Exact bytes are signed. Canonical JSON also excludes duplicate members.
final class ReleaseManifest {
  const ReleaseManifest._(
    this.sequence,
    this.notBefore,
    this.expiresAt,
    this.digest,
    this.deployments,
    this.revocations,
  );

  final int sequence;
  final DateTime notBefore;
  final DateTime expiresAt;
  final String digest;
  final List<ReleaseDeployment> deployments;
  final Set<String> revocations;

  static Future<ReleaseManifest> verify({
    required List<int> payload,
    required List<int> signature,
    required List<int> publicKey,
    required DateTime now,
    required int minimumSequence,
  }) async {
    if (payload.length > redpillManifestMaxBytes ||
        signature.length != 64 ||
        publicKey.length != 32 ||
        !await Ed25519().verify(
          payload,
          signature: Signature(
            signature,
            publicKey: SimplePublicKey(publicKey, type: KeyPairType.ed25519),
          ),
        )) {
      throw const FormatException('release-signature');
    }
    return validatePayload(payload, now: now, minimumSequence: minimumSequence);
  }

  /// Offline structural validation. Production uses [verify] exclusively.
  static ReleaseManifest validatePayload(
    List<int> payload, {
    required DateTime now,
    required int minimumSequence,
  }) {
    if (payload.length > redpillManifestMaxBytes) {
      throw const FormatException('release-size');
    }
    final source = utf8.decode(payload);
    final data = _map(jsonDecode(source));
    _require(canonicalJson(data) == source);
    _fields(data, {
      'schema',
      'sequence',
      'not_before',
      'expires_at',
      'deployments',
      'revocations',
    });
    _require(data['schema'] == redpillManifestSchema);
    final sequence = data['sequence'];
    _require(sequence is int &&
        sequence >= minimumSequence &&
        sequence > 0 &&
        sequence <= 9007199254740991);
    final notBefore = _date(data['not_before']);
    final expiresAt = _date(data['expires_at']);
    _require(!now.isBefore(notBefore) &&
        now.isBefore(expiresAt) &&
        expiresAt.difference(notBefore) <= const Duration(days: 90));
    final revocations = _strings(data['revocations'], (s) => redpillHex(s, 64));
    final entries = data['deployments'] as List;
    final deployments =
        entries.map((entry) => ReleaseDeployment._parse(_map(entry))).toList();
    final ids = <String>{};
    for (final deployment in deployments) {
      _require(ids.add(deployment.id) &&
          !revocations.contains(deployment.composeHash));
    }
    return ReleaseManifest._(
      sequence as int,
      notBefore,
      expiresAt,
      redpillSha256(payload),
      List.unmodifiable(deployments),
      Set.unmodifiable(revocations),
    );
  }
}

final class ReleaseDeployment {
  ReleaseDeployment._parse(Map<String, dynamic> value)
      : id = value['id'] as String,
        model = value['model'] as String?,
        origin = value['origin'] as String,
        tlsSpki = value['tls_spki_sha256'] as String,
        composeHash = value['compose_sha256'] as String,
        vmConfigHash = value['vm_config_sha256'] as String,
        osImage = value['os_image'] as String,
        osImageHash = value['os_image_sha256'] as String,
        mrTd = value['mrtd'] as String,
        rtmrs = List.unmodifiable((value['rtmr0_2'] as List).cast<String>()),
        appId = value['app_id'] as String,
        kmsCaPublicKey = value['kms_ca_spki'] as String,
        kmsRootPublicKey = value['kms_root_public_key'] as String?,
        images = Set.unmodifiable(_strings(value['images'], _image.hasMatch)),
        source = value['source'] as String {
    _fields(value, {
      'id',
      'model',
      'origin',
      'tls_spki_sha256',
      'compose_sha256',
      'vm_config_sha256',
      'os_image',
      'os_image_sha256',
      'production_os',
      'mrtd',
      'rtmr0_2',
      'app_id',
      'kms_ca_spki',
      'kms_root_public_key',
      'images',
      'source',
      'gateway_revision',
    });
    _require(_id.hasMatch(id) &&
        redpillHttpsOrigin(origin) &&
        [tlsSpki, composeHash, vmConfigHash, osImageHash]
            .every((s) => redpillHex(s, 64)) &&
        _id.hasMatch(osImage) &&
        value['production_os'] == true &&
        redpillHex(mrTd, 96) &&
        rtmrs.length == 3 &&
        rtmrs.every((s) => redpillHex(s, 96)) &&
        redpillHex(appId, 40) &&
        redpillHex(kmsCaPublicKey, 182) &&
        kmsCaPublicKey.startsWith(
            '3059301306072a8648ce3d020106082a8648ce3d03010703420004') &&
        images.isNotEmpty);
    final uri = Uri.tryParse(source);
    _require(uri?.scheme == 'https' &&
        uri!.host.isNotEmpty &&
        uri.userInfo.isEmpty &&
        source.length <= 1024);
    if (model == null) {
      _require(origin == 'https://api.redpill.ai' &&
          value['gateway_revision'] == redpillGatewayRevision &&
          redpillHex(kmsRootPublicKey, 66) &&
          (kmsRootPublicKey!.startsWith('02') ||
              kmsRootPublicKey!.startsWith('03')));
    } else {
      _require(_id.hasMatch(model!) &&
          value['gateway_revision'] == null &&
          kmsRootPublicKey == null);
    }
  }

  final String id;
  final String? model;
  final String origin;
  final String tlsSpki;
  final String composeHash;
  final String vmConfigHash;
  final String osImage;
  final String osImageHash;
  final String mrTd;
  final List<String> rtmrs;
  final String appId;
  final String kmsCaPublicKey;
  final String? kmsRootPublicKey;
  final Set<String> images;
  final String source;

  /// The signed hash commits to the exact app compose, including the launch
  /// policy, model configuration and any embedded scripts. This check also
  /// prohibits mutable image references in the service inventory.
  bool matchesCompose(String compose) {
    if (redpillSha256(utf8.encode(compose)) != composeHash) return false;
    try {
      final actual = _imagesInCompose(compose);
      return actual.length == images.length && images.containsAll(actual);
    } catch (_) {
      return false;
    }
  }
}

/// Extracts immutable service images for the offline preparation tool as well
/// as runtime checks. Artifact authors must review the full compose separately.
Set<String> releaseComposeImages(String compose) => _imagesInCompose(compose);

Set<String> _imagesInCompose(String compose) {
  final app = decodeRedpillJsonObject(compose);
  _require(app['runner'] == 'docker-compose');
  final docker = loadYaml(app['docker_compose_file'] as String) as Map;
  _require(!docker.containsKey('include'));
  final services = docker['services'] as Map;
  _require(services.isNotEmpty);
  return services.values.map((service) {
    _require(service is Map &&
        !service.containsKey('build') &&
        !service.containsKey('extends'));
    final image = (service as Map)['image'];
    _require(image is String && _image.hasMatch(image));
    return image as String;
  }).toSet();
}

Map<String, dynamic> _map(Object? value) => value as Map<String, dynamic>;
void _fields(Map<String, dynamic> data, Set<String> keys) {
  _require(data.length == keys.length && keys.containsAll(data.keys));
}

DateTime _date(Object? value) {
  _require(value is int && value >= 0 && value <= 253402300799);
  return DateTime.fromMillisecondsSinceEpoch((value as int) * 1000,
      isUtc: true);
}

Set<String> _strings(Object? value, bool Function(String) check) {
  final strings = (value as List).cast<String>();
  final result = strings.toSet();
  _require(result.length == strings.length && result.every(check));
  return result;
}

void _require(bool condition) {
  if (!condition) throw const FormatException('release-manifest');
}

/// A single persisted value binds the highest sequence to its exact payload.
/// Keeping the compiled minimum sequence current protects fresh installations.
String releaseCheckpoint(ReleaseManifest manifest, String? previous) {
  final revocations = manifest.revocations.toList()..sort();
  final next = canonicalJson({
    'sequence': manifest.sequence,
    'digest': manifest.digest,
    'revocations': revocations,
  });
  if (previous == null || previous == next) return next;
  if (previous.length > redpillManifestMaxBytes) {
    throw const FormatException('release-checkpoint');
  }
  final checkpoint = decodeRedpillJsonObject(previous);
  _fields(checkpoint, {'sequence', 'digest', 'revocations'});
  final priorSequence = checkpoint['sequence'];
  final priorRevocations = _strings(
    checkpoint['revocations'],
    (value) => redpillHex(value, 64),
  );
  if (priorSequence is! int ||
      priorSequence < 1 ||
      manifest.sequence <= priorSequence ||
      !redpillHex(checkpoint['digest'], 64) ||
      !manifest.revocations.containsAll(priorRevocations)) {
    throw const FormatException('release-rollback');
  }
  return next;
}
