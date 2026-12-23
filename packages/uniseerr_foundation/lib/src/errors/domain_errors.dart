import 'dart:convert';

import 'package:meta/meta.dart';
import 'package:shelf/shelf.dart' as shelf;

import '../security/secret_redactor.dart';

/// Base sealed exception type for typed domain errors mapped to HTTP responses.
@immutable
sealed class DomainError implements Exception {
  const DomainError({
    required this.statusCode,
    required this.code,
    required this.message,
  });

  final int statusCode;
  final String code;
  final String message;

  /// Converts this error into a JSON `shelf.Response` with `no-store` caching.
  shelf.Response toShelfResponse({SecretRedactor? redactor}) {
    final safeMessage = redactor != null
        ? redactor.redactString(message)
        : message;
    final payload = jsonEncode(<String, Object?>{
      'error': <String, Object?>{'code': code, 'message': safeMessage},
    });
    return shelf.Response(
      statusCode,
      body: payload,
      headers: _responseHeaders(),
    );
  }

  /// Additional response headers emitted by subclasses.
  Map<String, String> _responseHeaders() => const <String, String>{
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  };

  @override
  String toString() => '$code ($statusCode): $message';
}

/// HTTP 400 Bad Request.
final class ValidationError extends DomainError {
  const ValidationError(String message, {super.code = 'validation_error'})
    : super(statusCode: 400, message: message);
}

/// HTTP 401 Unauthorized.
final class UnauthorizedError extends DomainError {
  const UnauthorizedError(String message, {super.code = 'unauthorized'})
    : super(statusCode: 401, message: message);
}

/// HTTP 403 Forbidden.
final class ForbiddenError extends DomainError {
  const ForbiddenError(String message, {super.code = 'forbidden'})
    : super(statusCode: 403, message: message);
}

/// HTTP 404 Not Found.
final class NotFoundError extends DomainError {
  const NotFoundError(String message, {super.code = 'not_found'})
    : super(statusCode: 404, message: message);
}

/// HTTP 409 Conflict.
final class ConflictError extends DomainError {
  const ConflictError(String message, {super.code = 'conflict'})
    : super(statusCode: 409, message: message);
}

/// HTTP 415 Unsupported Media Type.
final class UnsupportedMediaTypeError extends DomainError {
  const UnsupportedMediaTypeError(
    String message, {
    super.code = 'unsupported_media_type',
  }) : super(statusCode: 415, message: message);
}

/// HTTP 429 Too Many Requests.
final class RateLimitError extends DomainError {
  const RateLimitError(
    String message, {
    super.code = 'rate_limited',
    this.retryAfter,
  }) : super(statusCode: 429, message: message);

  final Duration? retryAfter;

  @override
  Map<String, String> _responseHeaders() {
    final headers = <String, String>{
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    };
    final duration = retryAfter;
    if (duration != null) {
      final seconds = duration.isNegative
          ? 0
          : (duration.inMilliseconds + 999) ~/ 1000;
      headers['retry-after'] = '$seconds';
    }
    return headers;
  }
}

/// HTTP 502 Bad Gateway.
final class UpstreamError extends DomainError {
  const UpstreamError(String message, {super.code = 'upstream_error'})
    : super(statusCode: 502, message: message);
}

/// HTTP 503 Service Unavailable.
final class ServiceUnavailableError extends DomainError {
  const ServiceUnavailableError(
    String message, {
    super.code = 'service_unavailable',
  }) : super(statusCode: 503, message: message);
}
