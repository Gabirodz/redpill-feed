import 'dart:convert';

import 'package:yaml/yaml.dart';

import 'redpill_canonical_json.dart';
import 'redpill_release_manifest.dart';

/// Classification of external logging / telemetry egress present in a reviewed
/// deployment compose.
enum RedpillTelemetryPolicy {
  /// Arbitrary container stdout/stderr or journald collection with external
  /// forwarding (e.g. cvm-log-collector + Grafana Alloy -> Loki) is present.
  externalLoggingPresent('external_logging_present'),

  /// Only explicitly allowlisted structured non-content telemetry is forwarded.
  allowlistedStructuredOnly('allowlisted_structured_only'),

  /// No external log collector, sidecar, or log-forwarding egress is configured.
  noExternalEgress('no_external_egress');

  const RedpillTelemetryPolicy(this.wireValue);

  final String wireValue;

  static RedpillTelemetryPolicy? tryParse(Object? raw) {
    if (raw is! String) return null;
    for (final value in values) {
      if (value.wireValue == raw) return value;
    }
    return null;
  }
}

/// Deterministic security and telemetry profile extracted from an immutable
/// `app_compose.json` document.
///
/// Used both by `tool/redpill_release_feed.dart` (during security diff/review
/// and offline approval generation) and by the client when verifying that an
/// attested deployment's compose matches an independently approved profile.
final class RedpillComposeSecurityProfile {
  const RedpillComposeSecurityProfile._({
    required this.composeSha256,
    required this.profileSha256,
    required this.images,
    required this.services,
    required this.telemetryPolicy,
    required this.collectorServices,
    required this.journaldMounts,
    required this.externalLogDestinations,
    required this.privilegedServices,
    required this.suspiciousEnvFlags,
    required this.canonicalProfileJson,
  });

  final String composeSha256;
  final String profileSha256;
  final Set<String> images;
  final Map<String, Map<String, dynamic>> services;
  final RedpillTelemetryPolicy telemetryPolicy;
  final List<String> collectorServices;
  final List<String> journaldMounts;
  final List<String> externalLogDestinations;
  final List<String> privilegedServices;
  final List<String> suspiciousEnvFlags;
  final String canonicalProfileJson;

  static final _imageRe = RegExp(
    r'^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$',
  );
  static final _urlRe = RegExp('https?://[^\\s"\'<>]+');
  static final _collectorKeywords = <String>[
    'log-collector',
    'alloy',
    'loki',
    'fluent',
    'vector',
    'promtail',
    'otel',
    'opentelemetry',
    'filebeat',
    'logstash',
    'datadog',
    'sentry',
    'telemetry',
    'syslog',
  ];
  static final _suspiciousFlagKeywords = <String>[
    'log-requests',
    'log_requests',
    'log-body',
    'log_body',
    'trace_requests',
    'trace-requests',
    'debug_prompts',
    'rust_log',
    'loki',
    'grafana',
    'otel_exporter',
  ];

  /// Parses and deterministically summarizes [compose] (`app_compose.json`).
  ///
  /// Throws [FormatException] if the compose document uses ambiguous,
  /// unsupported, or mutable constructs (`include`, `build`, `extends`,
  /// non-digest-pinned images, or unsupported YAML shapes).
  static RedpillComposeSecurityProfile analyze(String compose) {
    final composeBytes = utf8.encode(compose);
    final composeHash = redpillSha256(composeBytes);
    final app = decodeRedpillJsonObject(compose);
    if (app['runner'] != 'docker-compose') {
      throw const FormatException('compose-unsupported-runner');
    }
    final dockerComposeRaw = app['docker_compose_file'];
    if (dockerComposeRaw is! String || dockerComposeRaw.isEmpty) {
      throw const FormatException('compose-missing-docker-compose');
    }
    final yamlDoc = loadYaml(dockerComposeRaw);
    if (yamlDoc is! YamlMap) {
      throw const FormatException('compose-yaml-not-map');
    }
    final docker = _convertYaml(yamlDoc);
    if (docker is! Map<String, dynamic>) {
      throw const FormatException('compose-yaml-not-map');
    }
    if (docker.containsKey('include')) {
      throw const FormatException('compose-include-unsupported');
    }
    final rawServices = docker['services'];
    if (rawServices is! Map<String, dynamic> || rawServices.isEmpty) {
      throw const FormatException('compose-services-empty');
    }

    final images = <String>{};
    final normalizedServices = <String, Map<String, dynamic>>{};
    final collectorServices = <String>{};
    final journaldMounts = <String>{};
    final externalLogDestinations = <String>{};
    final privilegedServices = <String>{};
    final suspiciousEnvFlags = <String>{};

    final sortedServiceNames = rawServices.keys.toList()..sort();
    for (final serviceName in sortedServiceNames) {
      final rawSvc = rawServices[serviceName];
      if (rawSvc is! Map<String, dynamic>) {
        throw FormatException('compose-service-invalid:$serviceName');
      }
      if (rawSvc.containsKey('build') || rawSvc.containsKey('extends')) {
        throw FormatException('compose-service-unsupported:$serviceName');
      }
      final image = rawSvc['image'];
      if (image is! String || !_imageRe.hasMatch(image)) {
        throw FormatException('compose-image-mutable:$serviceName');
      }
      images.add(image);

      final entrypoint = _normalizeStringOrList(rawSvc['entrypoint']);
      final command = _normalizeStringOrList(rawSvc['command']);
      final env = _normalizeEnvironment(rawSvc['environment']);
      final volumes = _normalizeStringList(rawSvc['volumes']);
      final ports = _normalizeStringList(rawSvc['ports']);
      final devices = _normalizeStringList(rawSvc['devices']);
      final capAdd = _normalizeStringList(rawSvc['cap_add']);
      final extraHosts = _normalizeStringList(rawSvc['extra_hosts']);
      final privileged = rawSvc['privileged'] == true;
      final networkMode = rawSvc['network_mode']?.toString();
      final pid = rawSvc['pid']?.toString();
      final ipc = rawSvc['ipc']?.toString();
      final logging = rawSvc['logging'];

      if (privileged) {
        privilegedServices.add(serviceName);
      }

      // Detect collectors / logging sidecars by name, image, or command/entrypoint.
      final lowerSvc = serviceName.toLowerCase();
      final lowerImg = image.toLowerCase();
      final isCollector = _collectorKeywords.any(
        (kw) => lowerSvc.contains(kw) || lowerImg.contains(kw),
      );
      if (isCollector) {
        collectorServices.add('$serviceName ($image)');
      }

      // Inspect mounts for journald or host log directories.
      for (final vol in volumes) {
        final lowerVol = vol.toLowerCase();
        if (lowerVol.contains('journal') ||
            lowerVol.contains('/var/log') ||
            lowerVol.contains('/run/log') ||
            lowerVol.contains('docker.sock')) {
          journaldMounts.add('$serviceName:$vol');
        }
      }

      // Inspect logging driver / options for external sinks.
      if (logging != null) {
        final loggingJson = canonicalJson(logging);
        for (final m in _urlRe.allMatches(loggingJson)) {
          externalLogDestinations.add('$serviceName:logging:${m.group(0)!}');
        }
        if (logging is Map<String, dynamic>) {
          final driver = logging['driver']?.toString().toLowerCase();
          if (driver != null &&
              driver != 'none' &&
              driver != 'json-file' &&
              driver != 'local') {
            collectorServices.add('$serviceName (logging-driver:$driver)');
          }
        }
      }

      // Inspect command, entrypoint, and environment for URLs and logging flags.
      final cmdAndEntry = <String>[...entrypoint, ...command];
      for (final token in cmdAndEntry) {
        final lower = token.toLowerCase();
        for (final m in _urlRe.allMatches(token)) {
          final url = m.group(0)!;
          if (_looksLikeLogEndpoint(url) || isCollector) {
            externalLogDestinations.add('$serviceName:arg:$url');
          }
        }
        for (final kw in _suspiciousFlagKeywords) {
          if (lower.contains(kw)) {
            suspiciousEnvFlags.add('$serviceName:arg:$token');
          }
        }
      }
      for (final entry in env.entries) {
        final kLower = entry.key.toLowerCase();
        final v = entry.value;
        for (final m in _urlRe.allMatches(v)) {
          final url = m.group(0)!;
          if (_looksLikeLogEndpoint(url) ||
              isCollector ||
              kLower.contains('log') ||
              kLower.contains('loki') ||
              kLower.contains('telemetry') ||
              kLower.contains('otel')) {
            externalLogDestinations.add('$serviceName:env:${entry.key}=$url');
          }
        }
        for (final kw in _suspiciousFlagKeywords) {
          if (kLower.contains(kw) || v.toLowerCase().contains(kw)) {
            suspiciousEnvFlags.add('$serviceName:env:${entry.key}');
          }
        }
      }

      normalizedServices[serviceName] = <String, dynamic>{
        'image': image,
        'entrypoint': entrypoint,
        'command': command,
        'environment': env,
        'volumes': volumes,
        'ports': ports,
        'devices': devices,
        'cap_add': capAdd,
        'extra_hosts': extraHosts,
        'privileged': privileged,
        if (networkMode != null) 'network_mode': networkMode,
        if (pid != null) 'pid': pid,
        if (ipc != null) 'ipc': ipc,
        if (logging != null) 'logging': logging,
      };
    }

    // Also inspect top-level app_compose metadata (features, pre-launch scripts,
    // allowed_envs, public_logs, public_sysinfo, etc.).
    final appPolicyFields = <String, dynamic>{};
    for (final key in (app.keys.toList()..sort())) {
      if (key == 'docker_compose_file') continue;
      appPolicyFields[key] = app[key];
      if (app[key] is String) {
        final rawStr = app[key] as String;
        for (final m in _urlRe.allMatches(rawStr)) {
          final url = m.group(0)!;
          if (_looksLikeLogEndpoint(url)) {
            externalLogDestinations.add('app_compose:$key:$url');
          }
        }
      }
    }

    final sortedCollectors = collectorServices.toList()..sort();
    final sortedJournald = journaldMounts.toList()..sort();
    final sortedDests = externalLogDestinations.toList()..sort();
    final sortedPriv = privilegedServices.toList()..sort();
    final sortedFlags = suspiciousEnvFlags.toList()..sort();

    final publicLogs = app['public_logs'] == true;
    final hasExternalLogging = sortedCollectors.isNotEmpty ||
        sortedJournald.isNotEmpty ||
        sortedDests.isNotEmpty ||
        publicLogs;
    final telemetryPolicy = hasExternalLogging
        ? RedpillTelemetryPolicy.externalLoggingPresent
        : RedpillTelemetryPolicy.noExternalEgress;

    final profileObj = <String, dynamic>{
      'schema': 'sanctum.redpill.compose-profile/v1',
      'compose_sha256': composeHash,
      'app_fields': appPolicyFields,
      'services': normalizedServices,
      'telemetry': <String, dynamic>{
        'policy': telemetryPolicy.wireValue,
        'collector_services': sortedCollectors,
        'journald_mounts': sortedJournald,
        'external_log_destinations': sortedDests,
        'privileged_services': sortedPriv,
        'suspicious_flags': sortedFlags,
      },
    };
    final canonicalProfile = canonicalJson(profileObj);
    final profileHash = redpillSha256(utf8.encode(canonicalProfile));

    return RedpillComposeSecurityProfile._(
      composeSha256: composeHash,
      profileSha256: profileHash,
      images: Set<String>.unmodifiable(images),
      services: Map<String, Map<String, dynamic>>.unmodifiable(
        normalizedServices,
      ),
      telemetryPolicy: telemetryPolicy,
      collectorServices: List<String>.unmodifiable(sortedCollectors),
      journaldMounts: List<String>.unmodifiable(sortedJournald),
      externalLogDestinations: List<String>.unmodifiable(sortedDests),
      privilegedServices: List<String>.unmodifiable(sortedPriv),
      suspiciousEnvFlags: List<String>.unmodifiable(sortedFlags),
      canonicalProfileJson: canonicalProfile,
    );
  }

  static bool _looksLikeLogEndpoint(String url) {
    final lower = url.toLowerCase();
    return lower.contains('loki') ||
        lower.contains('grafana') ||
        lower.contains('log') ||
        lower.contains('otel') ||
        lower.contains('telemetry') ||
        lower.contains('sentry') ||
        lower.contains('datadog') ||
        lower.contains('syslog');
  }

  static Object? _convertYaml(Object? node) {
    if (node is YamlMap) {
      final map = <String, dynamic>{};
      final keys = node.keys.map((k) => k.toString()).toList()..sort();
      for (final k in keys) {
        map[k] = _convertYaml(node[k]);
      }
      return map;
    }
    if (node is YamlList) {
      return [for (final item in node) _convertYaml(item)];
    }
    if (node == null || node is bool || node is int || node is String) {
      return node;
    }
    if (node is double) {
      if (!node.isFinite) throw const FormatException('compose-nonfinite-num');
      return node;
    }
    return node.toString();
  }

  static List<String> _normalizeStringOrList(Object? value) {
    if (value == null) return const [];
    if (value is String) return [value];
    if (value is List) {
      return [for (final item in value) item.toString()];
    }
    throw const FormatException('compose-invalid-command');
  }

  static List<String> _normalizeStringList(Object? value) {
    if (value == null) return const [];
    if (value is List) {
      final out = <String>[];
      for (final item in value) {
        if (item is Map<String, dynamic>) {
          out.add(canonicalJson(item));
        } else {
          out.add(item.toString());
        }
      }
      out.sort();
      return out;
    }
    throw const FormatException('compose-invalid-list');
  }

  static Map<String, String> _normalizeEnvironment(Object? value) {
    if (value == null) return const {};
    final map = <String, String>{};
    if (value is Map<String, dynamic>) {
      final keys = value.keys.toList()..sort();
      for (final k in keys) {
        map[k] = value[k]?.toString() ?? '';
      }
      return map;
    }
    if (value is List) {
      for (final item in value) {
        final s = item.toString();
        final eq = s.indexOf('=');
        if (eq < 0) {
          map[s] = '';
        } else {
          map[s.substring(0, eq)] = s.substring(eq + 1);
        }
      }
      final sorted = <String, String>{};
      for (final k in (map.keys.toList()..sort())) {
        sorted[k] = map[k]!;
      }
      return sorted;
    }
    throw const FormatException('compose-invalid-environment');
  }
}

/// Security-sensitive diff summary between a trusted baseline inventory and a
/// candidate inventory across ALL gateway and model deployments.
final class RedpillInventoryDiff {
  const RedpillInventoryDiff({
    required this.addedGateways,
    required this.removedGateways,
    required this.changedGateways,
    required this.addedModels,
    required this.removedModels,
    required this.changedModels,
    required this.telemetryFindings,
  });

  final List<String> addedGateways;
  final List<String> removedGateways;
  final List<String> changedGateways;
  final List<String> addedModels;
  final List<String> removedModels;
  final List<String> changedModels;
  final List<String> telemetryFindings;

  bool get hasSecurityChanges =>
      addedGateways.isNotEmpty ||
      changedGateways.isNotEmpty ||
      addedModels.isNotEmpty ||
      changedModels.isNotEmpty;

  /// Computes a comprehensive security diff between [previousFeed] and
  /// candidate [gateways] / [models], optionally incorporating analyzed
  /// [composeProfiles] (keyed by `compose_sha256`).
  static RedpillInventoryDiff compare({
    required Map<String, dynamic>? previousFeed,
    required List<Map<String, dynamic>> gateways,
    required List<Map<String, dynamic>> models,
    Map<String, RedpillComposeSecurityProfile> composeProfiles = const {},
  }) {
    final addedGateways = <String>[];
    final removedGateways = <String>[];
    final changedGateways = <String>[];
    final addedModels = <String>[];
    final removedModels = <String>[];
    final changedModels = <String>[];
    final telemetryFindings = <String>[];

    final prevGateways = <String, Map<String, dynamic>>{};
    final prevModels = <String, Map<String, dynamic>>{};
    if (previousFeed != null) {
      for (final g in ((previousFeed['gateways'] as List?) ?? const [])
          .cast<Map<String, dynamic>>()) {
        prevGateways[_gatewayIdentityKey(g)] = g;
      }
      for (final m in ((previousFeed['models'] as List?) ?? const [])
          .cast<Map<String, dynamic>>()) {
        prevModels[_modelIdentityKey(m)] = m;
      }
    }

    final nextGateways = <String, Map<String, dynamic>>{};
    for (final g in gateways) {
      final key = _gatewayIdentityKey(g);
      nextGateways[key] = g;
      final prev = prevGateways[key];
      if (prev == null) {
        addedGateways.add(
          '${g['release_tag']} (app_id=${g['app_id']}, compose=${g['compose_sha256']})',
        );
      } else if (_canonicalDeploymentCommit(prev) !=
          _canonicalDeploymentCommit(g)) {
        changedGateways.add(
          '${g['release_tag']} (app_id=${g['app_id']}, compose=${g['compose_sha256']})',
        );
      }
    }
    for (final entry in prevGateways.entries) {
      if (!nextGateways.containsKey(entry.key)) {
        final g = entry.value;
        removedGateways.add(
          '${g['release_tag']} (app_id=${g['app_id']}, compose=${g['compose_sha256']})',
        );
      }
    }

    final nextModels = <String, Map<String, dynamic>>{};
    for (final m in models) {
      final key = _modelIdentityKey(m);
      nextModels[key] = m;
      final prev = prevModels[key];
      if (prev == null) {
        addedModels.add(
          '${m['model']} @ ${m['release_tag']} (app_id=${m['app_id']}, compose=${m['compose_sha256']})',
        );
      } else if (_canonicalDeploymentCommit(prev) !=
          _canonicalDeploymentCommit(m)) {
        changedModels.add(
          '${m['model']} @ ${m['release_tag']} (app_id=${m['app_id']}, compose=${m['compose_sha256']})',
        );
      }
    }
    for (final entry in prevModels.entries) {
      if (!nextModels.containsKey(entry.key)) {
        final m = entry.value;
        removedModels.add(
          '${m['model']} @ ${m['release_tag']} (app_id=${m['app_id']}, compose=${m['compose_sha256']})',
        );
      }
    }

    // Report telemetry & security findings for every analyzed compose.
    final seenComposes = <String>{};
    for (final g in gateways) {
      final hash = g['compose_sha256'] as String;
      if (!seenComposes.add('gw:$hash')) continue;
      final profile = composeProfiles[hash];
      if (profile != null) {
        telemetryFindings
            .add(_formatProfileFinding('gateway:${g['release_tag']}', profile));
      }
    }
    for (final m in models) {
      final hash = m['compose_sha256'] as String;
      if (!seenComposes.add('model:$hash')) continue;
      final profile = composeProfiles[hash];
      if (profile != null) {
        telemetryFindings.add(
          _formatProfileFinding(
              'model:${m['workload']}/${m['release_tag']}', profile),
        );
      }
    }

    return RedpillInventoryDiff(
      addedGateways: List.unmodifiable(addedGateways..sort()),
      removedGateways: List.unmodifiable(removedGateways..sort()),
      changedGateways: List.unmodifiable(changedGateways..sort()),
      addedModels: List.unmodifiable(addedModels..sort()),
      removedModels: List.unmodifiable(removedModels..sort()),
      changedModels: List.unmodifiable(changedModels..sort()),
      telemetryFindings: List.unmodifiable(telemetryFindings..sort()),
    );
  }

  static String _gatewayIdentityKey(Map<String, dynamic> g) =>
      '${g['app_id']}:${g['compose_sha256']}';

  static String _modelIdentityKey(Map<String, dynamic> m) =>
      '${m['model']}:${m['app_id']}:${m['compose_sha256']}';

  static String _canonicalDeploymentCommit(Map<String, dynamic> entry) {
    final copy = Map<String, dynamic>.from(entry)..remove('id');
    return canonicalJson(copy);
  }

  static String _formatProfileFinding(
    String label,
    RedpillComposeSecurityProfile profile,
  ) {
    final parts = <String>[
      'policy=${profile.telemetryPolicy.wireValue}',
      'profile=${profile.profileSha256.substring(0, 16)}',
      if (profile.collectorServices.isNotEmpty)
        'collectors=${profile.collectorServices.join(', ')}',
      if (profile.journaldMounts.isNotEmpty)
        'journald=${profile.journaldMounts.join(', ')}',
      if (profile.externalLogDestinations.isNotEmpty)
        'destinations=${profile.externalLogDestinations.join(', ')}',
      if (profile.privilegedServices.isNotEmpty)
        'privileged=${profile.privilegedServices.join(', ')}',
      if (profile.suspiciousEnvFlags.isNotEmpty)
        'flags=${profile.suspiciousEnvFlags.join(', ')}',
    ];
    return '$label: ${parts.join(' | ')}';
  }
}
