import 'dart:async';
import 'dart:io';
import 'dart:math' as math;

import 'package:http/http.dart' as http;

import '../errors/domain_errors.dart';
import 'url_policy.dart';

/// Resolves a hostname to IP addresses. Injectable for deterministic testing.
typedef DnsLookup = Future<List<InternetAddress>> Function(String host);

/// Opens a raw TCP socket to an already-validated [InternetAddress].
/// Injectable for deterministic testing without bypassing IP validation.
typedef SocketConnector = Future<Socket> Function(
  InternetAddress address,
  int port, {
  Duration? timeout,
});

const Set<int> _redirectStatusCodes = <int>{301, 302, 303, 307, 308};

const Set<String> _crossOriginSensitiveHeaders = <String>{
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
};

const Set<String> _hopByHopManagedHeaders = <String>{
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
};

bool _containsUnsafeRedirectCharacters(String value) {
  if (value.isEmpty || value.contains(r'\')) {
    return true;
  }
  for (var index = 0; index < value.length; index++) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit < 0x20 || codeUnit == 0x7f) {
      return true;
    }
  }
  return false;
}

Future<Socket> _defaultSocketConnector(
  InternetAddress address,
  int port, {
  Duration? timeout,
}) {
  return Socket.connect(address, port, timeout: timeout);
}

Future<void> _discardResponse(HttpClientResponse response) async {
  try {
    await response
        .listen((_) {}, onError: (Object _) {}, cancelOnError: true)
        .cancel();
  } on Object {
    // Ignore cancellation errors on discarded responses.
  }
}

Stream<List<int>> _enforceResponseLimits(
  HttpClientResponse response, {
  required int maxResponseBytes,
  required DateTime deadline,
  required int? declaredContentLength,
}) {
  if (declaredContentLength != null &&
      declaredContentLength > maxResponseBytes) {
    unawaited(_discardResponse(response));
    throw UpstreamError(
      'Response exceeded maximum allowed size of $maxResponseBytes bytes.',
    );
  }

  return _readCappedChunks(
    response,
    maxResponseBytes: maxResponseBytes,
    deadline: deadline,
  );
}

Stream<List<int>> _readCappedChunks(
  HttpClientResponse response, {
  required int maxResponseBytes,
  required DateTime deadline,
}) async* {
  var totalBytes = 0;
  final iterator = StreamIterator<List<int>>(response);
  try {
    while (true) {
      final remaining = deadline.difference(DateTime.now());
      if (remaining <= Duration.zero) {
        throw const UpstreamError('Upstream response timed out.');
      }
      final bool hasNext;
      try {
        hasNext = await iterator.moveNext().timeout(remaining);
      } on TimeoutException {
        throw const UpstreamError('Upstream response timed out.');
      }
      if (!hasNext) {
        break;
      }
      if (DateTime.now().isAfter(deadline)) {
        throw const UpstreamError('Upstream response timed out.');
      }
      final chunk = iterator.current;
      totalBytes += chunk.length;
      if (totalBytes > maxResponseBytes) {
        throw UpstreamError(
          'Response exceeded maximum allowed size of $maxResponseBytes bytes.',
        );
      }
      yield chunk;
    }
  } finally {
    try {
      await iterator.cancel();
    } on Object {
      // Ignore cancellation errors on aborted response streams.
    }
  }
}

Map<String, String> _responseHeaders(HttpHeaders headers) {
  final result = <String, String>{};
  headers.forEach((name, values) {
    result[name] = values.join(', ');
  });
  return result;
}

void _abortRequest(HttpClientRequest ioRequest) {
  ioRequest.done.ignore();
  ioRequest.abort();
}

void _applyRequestHeaders(
  HttpClientRequest ioRequest,
  Uri uri,
  Map<String, String> headers,
) {
  ioRequest.headers.clear();
  ioRequest.headers.host = uri.host;
  ioRequest.headers.port = uri.port;
  for (final entry in headers.entries) {
    final lowerName = entry.key.toLowerCase();
    if (_hopByHopManagedHeaders.contains(lowerName)) {
      continue;
    }
    ioRequest.headers.set(entry.key, entry.value);
  }
}

/// Fail-closed SSRF-hardened HTTP client for outbound calls to public hosts.
///
/// Pins every connection to a DNS-resolved IP address verified by
/// [isPublicIpAddress], preserves TLS SNI and certificate hostname verification
/// via `SecureSocket.secure`, follows redirects manually while re-validating
/// every hop, strips sensitive headers on cross-origin redirects, disables
/// persistent cookies and environment proxies, and enforces a streaming byte
/// cap and per-request timeout.
class PublicHttpClient extends http.BaseClient {
  PublicHttpClient({
    this.httpsOnly = false,
    this.allowedHosts,
    this.exactHostOnly = false,
    this.maxRedirects = 5,
    this.maxResponseBytes = 10 * 1024 * 1024,
    this.timeout = const Duration(seconds: 30),
    DnsLookup? dnsLookup,
    SocketConnector? socketConnector,
  }) : _dnsLookup = dnsLookup ?? InternetAddress.lookup,
       _socketConnector = socketConnector ?? _defaultSocketConnector {
    if (maxRedirects < 0) {
      throw ArgumentError.value(maxRedirects, 'maxRedirects', 'Must be >= 0.');
    }
    if (maxResponseBytes <= 0) {
      throw ArgumentError.value(
        maxResponseBytes,
        'maxResponseBytes',
        'Must be > 0.',
      );
    }
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout', 'Must be > Duration.zero.');
    }

    _httpClient = HttpClient();
    _httpClient.autoUncompress = true;
    _httpClient.connectionTimeout = timeout;
    _httpClient.idleTimeout = Duration.zero;
    _httpClient.userAgent = null;
    _httpClient.findProxy = (_) => 'DIRECT';
    _httpClient.connectionFactory = _createPinnedConnection;
  }

  final bool httpsOnly;
  final Set<String>? allowedHosts;
  final bool exactHostOnly;
  final int maxRedirects;
  final int maxResponseBytes;
  final Duration timeout;

  final DnsLookup _dnsLookup;
  final SocketConnector _socketConnector;
  late final HttpClient _httpClient;
  bool _closed = false;

  Future<ConnectionTask<Socket>> _createPinnedConnection(
    Uri url,
    String? proxyHost,
    int? proxyPort,
  ) async {
    final host = url.host;
    if (host.isEmpty) {
      throw const ForbiddenError('Request URL is missing a host.');
    }

    final literalAddress = parseIpAddress(host);
    final List<InternetAddress> resolved;
    if (literalAddress != null) {
      resolved = <InternetAddress>[literalAddress];
    } else {
      resolved = await _dnsLookup(host);
    }

    if (resolved.isEmpty) {
      throw ForbiddenError('DNS lookup returned no addresses for "$host".');
    }

    for (final address in resolved) {
      if (!isPublicIpAddress(address)) {
        throw ForbiddenError(
          'Outbound connection to non-public address is blocked for "$host".',
        );
      }
    }

    final pinnedAddress = unwrapIpv4MappedAddress(resolved.first);
    final port = url.hasPort ? url.port : (url.scheme == 'https' ? 443 : 80);

    var cancelled = false;
    Socket? activeSocket;

    Future<Socket> connect() async {
      final rawSocket = await _socketConnector(
        pinnedAddress,
        port,
        timeout: timeout,
      );
      if (cancelled) {
        rawSocket.destroy();
        throw const SocketException('Connection cancelled.');
      }
      activeSocket = rawSocket;
      if (url.scheme.toLowerCase() == 'https') {
        final SecureSocket secureSocket;
        try {
          secureSocket = await SecureSocket.secure(
            rawSocket,
            host: host,
          ).timeout(timeout);
        } catch (_) {
          rawSocket.destroy();
          rethrow;
        }
        if (cancelled) {
          secureSocket.destroy();
          throw const SocketException('Connection cancelled.');
        }
        activeSocket = secureSocket;
        return secureSocket;
      }
      return rawSocket;
    }

    return ConnectionTask.fromSocket(connect(), () {
      cancelled = true;
      activeSocket?.destroy();
    });
  }

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (_closed) {
      throw StateError('PublicHttpClient has already been closed.');
    }

    final initialUri = validatePublicHttpUrl(
      request.url.toString(),
      httpsOnly: httpsOnly,
      allowedHosts: allowedHosts,
      exactHostOnly: exactHostOnly,
    );
    if (initialUri == null) {
      throw const ForbiddenError(
        'Request URL is blocked by outbound HTTP policy.',
      );
    }

    final deadline = DateTime.now().add(timeout);
    final effectiveMaxRedirects = math.max(
      0,
      math.min(maxRedirects, request.maxRedirects),
    );
    var currentUri = initialUri;
    var currentMethod = request.method.toUpperCase();
    final currentHeaders = Map<String, String>.from(request.headers);
    List<int>? bodyBytes = await _readRequestBody(request, deadline);
    var redirectCount = 0;

    while (true) {
      final remaining = deadline.difference(DateTime.now());
      if (remaining <= Duration.zero) {
        throw const UpstreamError('Outbound request timed out.');
      }

      final HttpClientRequest ioRequest;
      try {
        ioRequest = await _httpClient
            .openUrl(currentMethod, currentUri)
            .timeout(remaining);
      } on TimeoutException {
        throw const UpstreamError('Outbound request timed out.');
      }
      try {
        ioRequest.followRedirects = false;
        ioRequest.persistentConnection = false;

        final dropBody = bodyBytes == null || bodyBytes.isEmpty;
        _applyRequestHeaders(ioRequest, currentUri, currentHeaders);
        if (!dropBody) {
          ioRequest.contentLength = bodyBytes.length;
          ioRequest.add(bodyBytes);
        } else {
          ioRequest.contentLength = 0;
        }
      } catch (_) {
        _abortRequest(ioRequest);
        rethrow;
      }

      final closeRemaining = deadline.difference(DateTime.now());
      if (closeRemaining <= Duration.zero) {
        _abortRequest(ioRequest);
        throw const UpstreamError('Outbound request timed out.');
      }
      final HttpClientResponse ioResponse;
      try {
        ioResponse = await ioRequest.close().timeout(closeRemaining);
      } on TimeoutException {
        _abortRequest(ioRequest);
        throw const UpstreamError('Outbound request timed out.');
      }

      final location = ioResponse.headers.value(HttpHeaders.locationHeader);
      if (request.followRedirects &&
          _redirectStatusCodes.contains(ioResponse.statusCode) &&
          location != null &&
          location.isNotEmpty) {
        await _discardResponse(ioResponse);
        redirectCount += 1;
        if (redirectCount > effectiveMaxRedirects) {
          throw const UpstreamError('Too many redirects.');
        }
        if (_containsUnsafeRedirectCharacters(location)) {
          throw const ForbiddenError('Redirect location is malformed.');
        }

        final Uri resolvedTarget;
        try {
          resolvedTarget = currentUri.resolve(location);
        } on FormatException {
          throw const ForbiddenError('Redirect location is malformed.');
        }

        final nextUri = validatePublicHttpUrl(
          resolvedTarget.toString(),
          httpsOnly: httpsOnly,
          allowedHosts: allowedHosts,
          exactHostOnly: exactHostOnly,
        );
        if (nextUri == null) {
          throw const ForbiddenError(
            'Redirect target is blocked by outbound HTTP policy.',
          );
        }

        final currentOrigin = normalizeOrigin(currentUri.toString());
        final nextOrigin = normalizeOrigin(nextUri.toString());
        if (currentOrigin == null ||
            nextOrigin == null ||
            currentOrigin != nextOrigin) {
          currentHeaders.removeWhere(
            (key, _) =>
                _crossOriginSensitiveHeaders.contains(key.toLowerCase()),
          );
        }

        if (ioResponse.statusCode == 301 ||
            ioResponse.statusCode == 302 ||
            ioResponse.statusCode == 303) {
          if (currentMethod != 'GET' && currentMethod != 'HEAD') {
            currentMethod = 'GET';
            bodyBytes = null;
            currentHeaders.removeWhere((key, _) {
              final lower = key.toLowerCase();
              return lower == 'content-type' ||
                  lower == 'content-length' ||
                  lower == 'content-encoding';
            });
          }
        }

        currentUri = nextUri;
        continue;
      }

      final declaredLength = ioResponse.contentLength >= 0
          ? ioResponse.contentLength
          : null;
      final cappedStream = _enforceResponseLimits(
        ioResponse,
        maxResponseBytes: maxResponseBytes,
        deadline: deadline,
        declaredContentLength: declaredLength,
      );

      return http.StreamedResponse(
        cappedStream,
        ioResponse.statusCode,
        contentLength: declaredLength,
        request: request,
        headers: _responseHeaders(ioResponse.headers),
        isRedirect: ioResponse.isRedirect,
        persistentConnection: false,
        reasonPhrase: ioResponse.reasonPhrase,
      );
    }
  }

  Future<List<int>?> _readRequestBody(
    http.BaseRequest request,
    DateTime deadline,
  ) async {
    final remaining = deadline.difference(DateTime.now());
    if (remaining <= Duration.zero) {
      throw const UpstreamError('Outbound request timed out.');
    }
    try {
      final bytes = await request.finalize().toBytes().timeout(remaining);
      return bytes.isEmpty ? null : bytes;
    } on TimeoutException {
      throw const UpstreamError('Outbound request timed out.');
    }
  }

  @override
  void close() {
    if (_closed) {
      return;
    }
    _closed = true;
    _httpClient.close(force: true);
  }
}

/// Non-redirecting HTTP client for trusted internal service calls.
///
/// Permits private/loopback addresses for internal homelab services while
/// disabling redirects and persistent cookies and enforcing streaming byte caps
/// and per-request timeouts.
class NoRedirectHttpClient extends http.BaseClient {
  NoRedirectHttpClient({
    this.maxResponseBytes = 10 * 1024 * 1024,
    this.timeout = const Duration(seconds: 30),
    String Function(Uri url)? findProxy,
  }) {
    if (maxResponseBytes <= 0) {
      throw ArgumentError.value(
        maxResponseBytes,
        'maxResponseBytes',
        'Must be > 0.',
      );
    }
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout', 'Must be > Duration.zero.');
    }

    _httpClient = HttpClient()
      ..autoUncompress = true
      ..connectionTimeout = timeout
      ..userAgent = null
      ..findProxy = findProxy ?? (_) => 'DIRECT';
  }

  final int maxResponseBytes;
  final Duration timeout;
  late final HttpClient _httpClient;
  bool _closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (_closed) {
      throw StateError('NoRedirectHttpClient has already been closed.');
    }

    final deadline = DateTime.now().add(timeout);
    final remaining = deadline.difference(DateTime.now());
    if (remaining <= Duration.zero) {
      throw const UpstreamError('Upstream request timed out.');
    }

    final HttpClientRequest ioRequest;
    try {
      ioRequest = await _httpClient
          .openUrl(request.method, request.url)
          .timeout(remaining);
    } on TimeoutException {
      throw const UpstreamError('Upstream request timed out.');
    }
    try {
      ioRequest.followRedirects = false;
      ioRequest.persistentConnection = request.persistentConnection;

      _applyRequestHeaders(ioRequest, request.url, request.headers);
      final requestContentLength = request.contentLength;
      if (requestContentLength != null && requestContentLength >= 0) {
        ioRequest.contentLength = requestContentLength;
      } else {
        // `ioRequest.headers.clear()` resets chunkedTransferEncoding to false.
        ioRequest.contentLength = -1;
        ioRequest.headers.chunkedTransferEncoding = true;
      }

      final streamRemaining = deadline.difference(DateTime.now());
      if (streamRemaining <= Duration.zero) {
        throw const UpstreamError('Upstream request timed out.');
      }
      try {
        await ioRequest.addStream(request.finalize()).timeout(streamRemaining);
      } on TimeoutException {
        throw const UpstreamError('Upstream request timed out.');
      }
    } catch (_) {
      _abortRequest(ioRequest);
      rethrow;
    }

    final closeRemaining = deadline.difference(DateTime.now());
    if (closeRemaining <= Duration.zero) {
      _abortRequest(ioRequest);
      throw const UpstreamError('Upstream request timed out.');
    }
    final HttpClientResponse ioResponse;
    try {
      ioResponse = await ioRequest.close().timeout(closeRemaining);
    } on TimeoutException {
      _abortRequest(ioRequest);
      throw const UpstreamError('Upstream request timed out.');
    }

    final declaredLength = ioResponse.contentLength >= 0
        ? ioResponse.contentLength
        : null;
    final cappedStream = _enforceResponseLimits(
      ioResponse,
      maxResponseBytes: maxResponseBytes,
      deadline: deadline,
      declaredContentLength: declaredLength,
    );

    return http.StreamedResponse(
      cappedStream,
      ioResponse.statusCode,
      contentLength: declaredLength,
      request: request,
      headers: _responseHeaders(ioResponse.headers),
      isRedirect: ioResponse.isRedirect,
      persistentConnection: ioResponse.persistentConnection,
      reasonPhrase: ioResponse.reasonPhrase,
    );
  }

  @override
  void close() {
    if (_closed) {
      return;
    }
    _closed = true;
    _httpClient.close(force: true);
  }
}
