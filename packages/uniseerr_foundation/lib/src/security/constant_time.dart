import 'dart:convert';

import 'package:crypto/crypto.dart';

/// Returns the lowercase hexadecimal SHA-256 digest of [input].
String sha256Hex(String input) {
  return sha256.convert(utf8.encode(input)).toString();
}

/// Compares two byte lists without early return so execution time does not
/// reveal the position of the first differing byte.
bool constantTimeEqualsBytes(List<int> left, List<int> right) {
  var difference = left.length ^ right.length;
  final maxLength = left.length >= right.length ? left.length : right.length;
  for (var index = 0; index < maxLength; index++) {
    final leftByte = index < left.length ? left[index] : 0;
    final rightByte = index < right.length ? right[index] : 0;
    difference |= leftByte ^ rightByte;
  }
  return difference == 0;
}

/// Compares two strings by comparing their SHA-256 digests in constant time so
/// neither content nor length leaks through timing.
bool constantTimeEqualsString(String left, String right) {
  final leftDigest = sha256.convert(utf8.encode(left)).bytes;
  final rightDigest = sha256.convert(utf8.encode(right)).bytes;
  return constantTimeEqualsBytes(leftDigest, rightDigest);
}

/// Signs and verifies timestamped HMAC-SHA256 webhook payloads.
final class HmacWebhookSigner {
  HmacWebhookSigner._();

  static final RegExp _digitsOnly = RegExp(r'^\d+$');
  static const int _minimumEpochSeconds = -8640000000000;
  static const int _maximumEpochSeconds = 8640000000000;

  /// Computes a `sha256=<hex>` HMAC signature over `<timestamp>.<body>`.
  static String sign({
    required String secret,
    required String timestamp,
    required List<int> body,
  }) {
    final hmac = Hmac(sha256, utf8.encode(secret));
    final prefix = utf8.encode('$timestamp.');
    final payload = <int>[...prefix, ...body];
    return 'sha256=${hmac.convert(payload)}';
  }

  /// Verifies a timestamped HMAC webhook signature in constant time and
  /// rejects timestamps outside [maxSkew]. Fails closed on any missing or
  /// malformed input.
  static bool verify({
    required String secret,
    required String? signatureHeader,
    required String? timestampHeader,
    required List<int> body,
    Duration maxSkew = const Duration(seconds: 300),
    DateTime Function()? clock,
  }) {
    if (secret.isEmpty ||
        signatureHeader == null ||
        signatureHeader.isEmpty ||
        timestampHeader == null ||
        timestampHeader.isEmpty ||
        maxSkew.isNegative) {
      return false;
    }
    if (!_digitsOnly.hasMatch(timestampHeader)) {
      return false;
    }
    final epochSeconds = int.tryParse(timestampHeader);
    if (epochSeconds == null ||
        epochSeconds < _minimumEpochSeconds ||
        epochSeconds > _maximumEpochSeconds) {
      return false;
    }
    final timestamp = DateTime.fromMillisecondsSinceEpoch(
      epochSeconds * 1000,
      isUtc: true,
    );
    final now = (clock ?? DateTime.now)().toUtc();
    if (now.difference(timestamp).abs() > maxSkew) {
      return false;
    }
    if (!signatureHeader.startsWith('sha256=')) {
      return false;
    }
    final expected = sign(
      secret: secret,
      timestamp: timestampHeader,
      body: body,
    );
    return constantTimeEqualsString(expected, signatureHeader);
  }
}
