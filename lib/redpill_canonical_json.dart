import 'dart:convert';

import 'redpill_contracts.dart';

const _invalidJson = SecurityFailure('invalid_json');
const _maxSafeInteger = 9007199254740991;

// RFC 8785 canonical JSON for I-JSON values. Dart compares String values
// lexicographically by UTF-16 code unit, which is the ordering JCS specifies.
String canonicalJson(Object? value) {
  final output = StringBuffer();
  _writeCanonical(output, value, 0);
  return output.toString();
}

void _writeCanonical(StringBuffer output, Object? value, int depth) {
  if (depth > 64) throw _invalidJson;
  switch (value) {
    case null || bool():
      output.write(value);
    case String():
      validateRedpillJsonString(value);
      output.write(jsonEncode(value));
    case int():
      if (value < -_maxSafeInteger || value > _maxSafeInteger) {
        throw _invalidJson;
      }
      output.write(value);
    case double():
      output.write(_canonicalDouble(value));
    case List<Object?>():
      output.write('[');
      for (var i = 0; i < value.length; i++) {
        if (i != 0) output.write(',');
        _writeCanonical(output, value[i], depth + 1);
      }
      output.write(']');
    case Map<Object?, Object?>():
      final keys = <String>[];
      for (final key in value.keys) {
        if (key is! String) throw _invalidJson;
        keys.add(key);
      }
      keys.sort();
      output.write('{');
      for (var i = 0; i < keys.length; i++) {
        if (i != 0) output.write(',');
        final key = keys[i];
        _writeCanonical(output, key, depth + 1);
        output.write(':');
        _writeCanonical(output, value[key], depth + 1);
      }
      output.write('}');
    default:
      throw _invalidJson;
  }
}

String _canonicalDouble(double value) {
  if (!value.isFinite) throw _invalidJson;
  if (value == 0) return '0';

  // Dart and ECMAScript use the shortest round-trip decimal representation.
  // Reformat that representation by ECMAScript's fixed/scientific thresholds.
  final sign = value.isNegative ? '-' : '';
  final parts = value.abs().toString().split('e');
  final mantissa = parts.first;
  final point = mantissa.indexOf('.');
  var digits = mantissa.replaceAll('.', '');
  var decimal = (point < 0 ? mantissa.length : point) +
      (parts.length == 2 ? int.parse(parts[1]) : 0);
  while (digits.startsWith('0')) {
    digits = digits.substring(1);
    decimal--;
  }
  while (digits.endsWith('0')) {
    digits = digits.substring(0, digits.length - 1);
  }

  if (decimal > 0 && decimal <= 21) {
    if (decimal >= digits.length) {
      return sign + digits.padRight(decimal, '0');
    }
    return '$sign${digits.substring(0, decimal)}.${digits.substring(decimal)}';
  }
  if (decimal <= 0 && decimal > -6) {
    return '${sign}0.${digits.padLeft(digits.length - decimal, '0')}';
  }
  final fraction = digits.length == 1 ? '' : '.${digits.substring(1)}';
  final exponent = decimal - 1;
  return '$sign${digits[0]}${fraction}e${exponent >= 0 ? '+' : ''}$exponent';
}

void validateRedpillJsonString(String text) {
  for (var i = 0; i < text.length; i++) {
    final unit = text.codeUnitAt(i);
    if (unit < 0xd800 || unit > 0xdfff) continue;
    if (unit > 0xdbff || ++i == text.length) throw _invalidJson;
    final trail = text.codeUnitAt(i);
    if (trail < 0xdc00 || trail > 0xdfff) throw _invalidJson;
  }
}

// Dart's default JSON decoder replaces duplicate object members. Detect them
// before a receipt, quote, body commitment or MAC can verify an ambiguous value.
Map<String, dynamic> decodeRedpillJsonObject(String text) {
  try {
    final reader = _JsonReader(text);
    final value = reader.read(0);
    reader.space();
    if (value is! Map<String, dynamic> || reader.offset != text.length) {
      throw _invalidJson;
    }
    return value;
  } on FormatException {
    throw _invalidJson;
  }
}

final class _JsonReader {
  _JsonReader(this.text);

  final String text;
  int offset = 0;

  int get current => offset < text.length ? text.codeUnitAt(offset) : -1;

  void space() {
    while (current == 0x20 || current == 9 || current == 10 || current == 13) {
      offset++;
    }
  }

  bool _consume(int unit) {
    if (current != unit) return false;
    offset++;
    return true;
  }

  void _expect(int unit) {
    if (!_consume(unit)) throw _invalidJson;
  }

  Object? read(int depth) {
    if (depth > 64) throw _invalidJson;
    space();
    switch (current) {
      case 0x7b: // {
        offset++;
        space();
        final members = <String, dynamic>{};
        if (_consume(0x7d)) return members;
        do {
          space();
          final key = _readString();
          if (members.containsKey(key)) throw _invalidJson;
          space();
          _expect(0x3a);
          members[key] = read(depth + 1);
          space();
        } while (_consume(0x2c));
        _expect(0x7d);
        return members;
      case 0x5b: // [
        offset++;
        space();
        final values = <Object?>[];
        if (_consume(0x5d)) return values;
        do {
          values.add(read(depth + 1));
          space();
        } while (_consume(0x2c));
        _expect(0x5d);
        return values;
      case 0x22: // "
        return _readString();
      default:
        final start = offset;
        while (current >= 0 &&
            current > 0x20 &&
            current != 0x2c &&
            current != 0x5d &&
            current != 0x7d) {
          offset++;
        }
        final token = text.substring(start, offset);
        final value = jsonDecode(token);
        if (value == null || value is bool) return value;
        if (value is int &&
            value >= -_maxSafeInteger &&
            value <= _maxSafeInteger) {
          return value;
        }
        // A decimal integer outside the range of Dart's int decoder can be
        // returned as a double. Reject it by inspecting the original token.
        if (value is double &&
            value.isFinite &&
            (token.contains('.') ||
                token.contains('e') ||
                token.contains('E'))) {
          return value;
        }
        throw _invalidJson;
    }
  }

  String _readString() {
    final start = offset;
    _expect(0x22);
    while (current >= 0) {
      if (_consume(0x22)) {
        final value = jsonDecode(text.substring(start, offset)) as String;
        validateRedpillJsonString(value);
        return value;
      }
      if (_consume(0x5c) && current < 0) break;
      offset++;
    }
    throw _invalidJson;
  }
}
