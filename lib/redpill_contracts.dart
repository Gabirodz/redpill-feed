/// Codes are static diagnostics. Never include response bodies or request data.
final class SecurityFailure implements Exception {
  const SecurityFailure(this.code, {this.detail});
  final String code;
  final Object? detail;

  @override
  String toString() => 'Security check failed ($code)';
}

enum RedpillStage { checking, ready, generating, verifying, verified, blocked }
