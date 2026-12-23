import 'dart:convert';
import 'dart:io';

import 'package:logging/logging.dart';
import 'package:shelf/shelf.dart' as shelf;

import '../errors/domain_errors.dart';
import 'proxy_trust.dart';
import 'secret_redactor.dart';
import 'url_policy.dart';

/// Strict default Content Security Policy compatible with self-hosted apps.
const String defaultContentSecurityPolicy =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; "
    "base-uri 'self'";

const Set<String> _mutatingHttpMethods = <String>{
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
};

const Set<String> _bodyRequiredJsonMethods = <String>{'POST', 'PUT', 'PATCH'};

String _normalizedPath(shelf.Request request) => '/${request.url.path}';

bool _defaultIsNoStorePath(String path) {
  return path == '/api' ||
      path.startsWith('/api/') ||
      path == '/api-docs' ||
      path.startsWith('/api-docs/') ||
      path == '/auth' ||
      path.startsWith('/auth/') ||
      path == '/login' ||
      path.startsWith('/login/') ||
      path == '/logout' ||
      path.startsWith('/logout/') ||
      path == '/setup' ||
      path.startsWith('/setup/');
}

bool _hasMachineAuth(shelf.Request request) {
  final apiKey = request.headers['x-api-key'];
  if (apiKey != null && apiKey.trim().isNotEmpty) {
    return true;
  }
  final authorization = request.headers['authorization'];
  if (authorization != null) {
    final trimmed = authorization.trim();
    if (trimmed.length > 7 &&
        trimmed.substring(0, 7).toLowerCase() == 'bearer ' &&
        trimmed.substring(7).trim().isNotEmpty) {
      return true;
    }
  }
  return false;
}

String? _defaultDirectHostResolver(shelf.Request request) {
  final info = request.context['shelf.io.connection_info'];
  if (info is HttpConnectionInfo) {
    return info.remoteAddress.address;
  }
  return null;
}

bool _isJsonMediaType(String? contentTypeHeader) {
  if (contentTypeHeader == null || contentTypeHeader.trim().isEmpty) {
    return false;
  }
  final mediaType = contentTypeHeader.split(';').first.trim().toLowerCase();
  return mediaType == 'application/json';
}

/// Applies baseline security response headers and `Cache-Control: no-store` on
/// `/api`, `/api/`, `/api-docs`, `/api-docs/`, `/auth`, `/auth/`, `/login`,
/// `/logout`, `/setup` paths, as well as any URI matched by [isNoStorePath].
shelf.Middleware securityHeadersMiddleware({
  String? contentSecurityPolicy,
  bool Function(Uri uri)? isNoStorePath,
}) {
  final policy = contentSecurityPolicy ?? defaultContentSecurityPolicy;
  return (shelf.Handler innerHandler) {
    return (shelf.Request request) async {
      final response = await innerHandler(request);
      final headers = <String, Object>{
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'content-security-policy': policy,
      };
      final shouldNoStore =
          _defaultIsNoStorePath(_normalizedPath(request)) ||
          (isNoStorePath?.call(request.requestedUri) ?? false);
      if (shouldNoStore) {
        headers['cache-control'] = 'no-store';
      }
      return response.change(headers: headers);
    };
  };
}

/// Enforces same-origin CSRF protection and JSON `Content-Type` validation on
/// mutating HTTP requests unless exempted via [webhookExemptPaths].
///
/// Requests carrying `X-Api-Key` or `Authorization: Bearer` skip the
/// Origin/Referer CSRF check, but JSON `Content-Type` validation (`415`) is
/// still enforced on JSON-body mutation routes so unvalidated machine-auth
/// headers never bypass media-type enforcement.
///
/// **Security contract:** Downstream authentication MUST return `401`
/// whenever `X-Api-Key` or `Authorization: Bearer` headers are present and
/// invalid, without falling back to cookie authentication.
shelf.Middleware sameOriginCsrfMiddleware({
  required TrustedProxyPolicy proxyPolicy,
  String? publicBaseUrl,
  Set<String> webhookExemptPaths = const <String>{},
  bool Function(String path)? requireJsonContentType,
  String? Function(shelf.Request request)? directHostResolver,
  SecretRedactor? redactor,
}) {
  final resolveDirectHost = directHostResolver ?? _defaultDirectHostResolver;
  return (shelf.Handler innerHandler) {
    return (shelf.Request request) async {
      final method = request.method.toUpperCase();
      if (!_mutatingHttpMethods.contains(method)) {
        return innerHandler(request);
      }

      final path = _normalizedPath(request);
      if (webhookExemptPaths.contains(path)) {
        return innerHandler(request);
      }

      if (!_hasMachineAuth(request)) {
        final secFetchSite = request.headers['sec-fetch-site']
            ?.trim()
            .toLowerCase();
        if (secFetchSite != null &&
            secFetchSite.isNotEmpty &&
            secFetchSite != 'same-origin' &&
            secFetchSite != 'none') {
          return const ForbiddenError('Cross-site request blocked.')
              .toShelfResponse(redactor: redactor);
        }

        final directHost = resolveDirectHost(request);
        final expectedOrigin = extractRequestOrigin(
          requestUri: request.requestedUri,
          directHost: directHost,
          forwardedHostLines:
              request.headersAll['x-forwarded-host'] ?? const <String>[],
          forwardedProtocolLines:
              request.headersAll['x-forwarded-proto'] ?? const <String>[],
          policy: proxyPolicy,
          publicBaseUrl: publicBaseUrl,
        );
        if (expectedOrigin == null) {
          return const ForbiddenError(
            'Unable to determine authoritative request origin.',
          ).toShelfResponse(redactor: redactor);
        }

        final originHeader = request.headers['origin']?.trim();
        final refererHeader = request.headers['referer']?.trim();
        if (originHeader != null && originHeader.isNotEmpty) {
          final candidate = normalizeOrigin(originHeader);
          if (candidate == null || candidate != expectedOrigin) {
            return const ForbiddenError(
              'Origin does not match expected request origin.',
            ).toShelfResponse(redactor: redactor);
          }
        } else if (refererHeader != null && refererHeader.isNotEmpty) {
          final candidate = normalizeOrigin(refererHeader);
          if (candidate == null || candidate != expectedOrigin) {
            return const ForbiddenError(
              'Referer does not match expected request origin.',
            ).toShelfResponse(redactor: redactor);
          }
        } else {
          return const ForbiddenError(
            'Missing Origin or Referer header on mutating request.',
          ).toShelfResponse(redactor: redactor);
        }
      }

      final shouldRequireJson = requireJsonContentType?.call(path) ?? true;
      final hasBody = (request.contentLength ?? 0) > 0;
      if (shouldRequireJson &&
          (_bodyRequiredJsonMethods.contains(method) || hasBody) &&
          !_isJsonMediaType(request.headers['content-type'])) {
        return const UnsupportedMediaTypeError(
          'Expected Content-Type: application/json.',
        ).toShelfResponse(redactor: redactor);
      }

      return innerHandler(request);
    };
  };
}

/// Converts [DomainError] and unexpected exceptions into sanitized JSON
/// responses without leaking stack traces or registered secrets.
shelf.Middleware domainErrorMiddleware({
  SecretRedactor? redactor,
  Logger? logger,
}) {
  return (shelf.Handler innerHandler) {
    return (shelf.Request request) async {
      try {
        return await innerHandler(request);
      } on shelf.HijackException {
        rethrow;
      } on DomainError catch (error) {
        return error.toShelfResponse(redactor: redactor);
      } on Object catch (error, stackTrace) {
        final safeError = redactor != null
            ? redactor.redactString(error.toString())
            : error.toString();
        final safeStackTrace = redactor != null
            ? redactor.redactString(stackTrace.toString())
            : stackTrace.toString();
        logger?.severe(
          'Unhandled error for ${request.method} /${request.url.path}: '
          '$safeError',
          safeStackTrace,
        );
        return shelf.Response.internalServerError(
          body: jsonEncode(<String, Object?>{
            'error': const <String, Object?>{
              'code': 'internal_error',
              'message': 'An unexpected internal error occurred.',
            },
          }),
          headers: const <String, String>{
            'content-type': 'application/json; charset=utf-8',
            'cache-control': 'no-store',
          },
        );
      }
    };
  };
}
