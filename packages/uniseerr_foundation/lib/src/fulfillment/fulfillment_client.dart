import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../errors/domain_errors.dart';
import '../security/secret_redactor.dart';
import '../security/service_http_client.dart';
import '_json_helpers.dart';
import 'fulfillment_models.dart';

/// Client for communicating with Inkarr and Phonarr over Fulfillment Protocol v1.
///
/// Uses `NoRedirectHttpClient` by default so API keys never leak across
/// redirects and internal homelab hostnames remain reachable.
class FulfillmentClient {
  FulfillmentClient({
    required String baseUrl,
    required this._apiKey,
    http.Client? httpClient,
    SecretRedactor? redactor,
    Duration timeout = const Duration(seconds: 30),
  }) : _serviceClient = ServiceHttpClient(
         baseUrl: baseUrl,
         serviceName: 'fulfillment service',
         httpClient: httpClient,
         redactor: redactor,
         timeout: timeout,
       ) {
    _serviceClient.redactor.register(_apiKey);
  }

  final String _apiKey;
  final ServiceHttpClient _serviceClient;

  /// Fetches service status, capabilities, and enabled providers.
  Future<FulfillmentSystemStatus> getSystemStatus() async {
    final json = await _sendJson('GET', const <String>[
      'api',
      'v1',
      'system',
      'status',
    ]);
    return FulfillmentSystemStatus.fromJson(json);
  }

  /// Browses catalog items across one or all providers.
  Future<List<FulfillmentCatalogItem>> browseCatalog({
    String? providerId,
    String? query,
    String? sort,
    int page = 1,
    int limit = 24,
    Map<String, String> filters = const <String, String>{},
  }) async {
    final parameters = <String, Object?>{
      'page': '$page',
      'limit': '$limit',
      if (providerId != null && providerId.isNotEmpty) 'providerId': providerId,
      if (query != null && query.isNotEmpty) 'query': query,
      if (sort != null && sort.isNotEmpty) 'sort': sort,
      ...filters,
    };
    final decoded = await _sendRawJson('GET', const <String>[
      'api',
      'v1',
      'catalog',
      'browse',
    ], queryParameters: parameters);
    return _extractItemList(decoded)
        .map(FulfillmentCatalogItem.fromJson)
        .toList(growable: false);
  }

  /// Searches catalog items for [query].
  Future<List<FulfillmentCatalogItem>> searchCatalog({
    required String query,
    String? providerId,
    int page = 1,
    int limit = 24,
  }) async {
    final parameters = <String, Object?>{
      'query': query,
      'page': '$page',
      'limit': '$limit',
      if (providerId != null && providerId.isNotEmpty) 'providerId': providerId,
    };
    final decoded = await _sendRawJson('GET', const <String>[
      'api',
      'v1',
      'catalog',
      'search',
    ], queryParameters: parameters);
    return _extractItemList(decoded)
        .map(FulfillmentCatalogItem.fromJson)
        .toList(growable: false);
  }

  /// Fetches full metadata detail for a single catalog item.
  Future<FulfillmentCatalogDetail> getCatalogItem(
    String providerId,
    String externalId,
  ) async {
    final json = await _sendJson('GET', <String>[
      'api',
      'v1',
      'catalog',
      providerId,
      externalId,
    ]);
    return FulfillmentCatalogDetail.fromJson(json);
  }

  /// Downloads cover image bytes for a catalog [coverRef].
  Future<Uint8List> fetchCoverBytes(String coverRef) async {
    final uri = _buildUri(
      const <String>['api', 'v1', 'catalog', 'cover'],
      queryParameters: <String, Object?>{'ref': coverRef},
    );
    final response = await _send(
      http.Request('GET', uri)..headers.addAll(_baseHeaders()),
    );
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _mapHttpError(response.statusCode, response.body);
    }
    return response.bodyBytes;
  }

  /// Searches indexer releases associated with a catalog query or item.
  Future<List<FulfillmentReleaseCandidate>> searchReleases({
    required String query,
    String? providerId,
    String? externalId,
  }) async {
    final parameters = <String, Object?>{
      'query': query,
      if (providerId != null && providerId.isNotEmpty) 'providerId': providerId,
      if (externalId != null && externalId.isNotEmpty) 'externalId': externalId,
    };
    final decoded = await _sendRawJson('GET', const <String>[
      'api',
      'v1',
      'releases',
      'search',
    ], queryParameters: parameters);
    return _extractItemList(decoded)
        .map(FulfillmentReleaseCandidate.fromJson)
        .toList(growable: false);
  }

  /// Submits a new fulfillment request.
  Future<FulfillmentJobStatus> createRequest(
    FulfillmentRequestPayload payload,
  ) async {
    final json = await _sendJson('POST', const <String>[
      'api',
      'v1',
      'requests',
    ], body: payload.toJson());
    return FulfillmentJobStatus.fromJson(json);
  }

  /// Fetches statuses for the specified [remoteRequestIds].
  Future<List<FulfillmentJobStatus>> getRequestsStatus(
    List<String> remoteRequestIds,
  ) async {
    if (remoteRequestIds.isEmpty) {
      return const <FulfillmentJobStatus>[];
    }
    final decoded = await _sendRawJson(
      'GET',
      const <String>['api', 'v1', 'requests', 'status'],
      queryParameters: <String, Object?>{'ids': remoteRequestIds},
    );
    return _extractItemList(decoded)
        .map(FulfillmentJobStatus.fromJson)
        .toList(growable: false);
  }

  /// Cancels an active fulfillment request.
  Future<FulfillmentJobStatus> cancelRequest(String remoteRequestId) async {
    final json = await _sendJson('POST', <String>[
      'api',
      'v1',
      'requests',
      remoteRequestId,
      'cancel',
    ]);
    return FulfillmentJobStatus.fromJson(json);
  }

  /// Lists promoted library items from the fulfillment service.
  Future<List<FulfillmentLibraryItem>> listLibrary({
    int page = 1,
    int limit = 50,
  }) async {
    final decoded = await _sendRawJson(
      'GET',
      const <String>['api', 'v1', 'library'],
      queryParameters: <String, Object?>{'page': '$page', 'limit': '$limit'},
    );
    return _extractItemList(decoded)
        .map(FulfillmentLibraryItem.fromJson)
        .toList(growable: false);
  }

  /// Fetches a single promoted library item.
  Future<FulfillmentLibraryItem> getLibraryItem(String externalId) async {
    final json = await _sendJson('GET', <String>[
      'api',
      'v1',
      'library',
      externalId,
    ]);
    return FulfillmentLibraryItem.fromJson(json);
  }

  /// Executes a post-promotion action on a library item.
  Future<FulfillmentActionResult> runLibraryAction(
    String externalId,
    String action,
    Map<String, Object?> parameters,
  ) async {
    final requestPayload = FulfillmentActionRequest(
      action: action,
      parameters: parameters,
    );
    final json = await _sendJson('POST', <String>[
      'api',
      'v1',
      'library',
      externalId,
      'actions',
    ], body: requestPayload.toJson());
    return FulfillmentActionResult.fromJson(json);
  }

  /// Synchronizes a per-user DLsite session payload to the fulfillment service.
  Future<void> syncUserDlsiteSession({
    required int userId,
    required Map<String, Object?> sessionPayload,
  }) async {
    final response = await _send(
      _buildJsonRequest('PUT', <String>[
        'api',
        'v1',
        'users',
        '$userId',
        'dlsite-session',
      ], body: sessionPayload),
    );
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _mapHttpError(response.statusCode, response.body);
    }
  }

  /// Clears a per-user DLsite session from the fulfillment service.
  Future<void> clearUserDlsiteSession({required int userId}) async {
    final response = await _send(
      http.Request(
        'DELETE',
        _buildUri(<String>['api', 'v1', 'users', '$userId', 'dlsite-session']),
      )..headers.addAll(_baseHeaders()),
    );
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _mapHttpError(response.statusCode, response.body);
    }
  }

  /// Releases underlying HTTP client resources if owned by this instance.
  void close() => _serviceClient.close();

  Map<String, String> _baseHeaders() => <String, String>{
    'x-api-key': _apiKey,
    'accept': 'application/json',
  };

  Uri _buildUri(
    List<String> segments, {
    Map<String, Object?>? queryParameters,
  }) => _serviceClient.buildUriWithSegments(
    segments,
    queryParameters: queryParameters,
  );

  http.Request _buildJsonRequest(
    String method,
    List<String> segments, {
    Map<String, Object?>? queryParameters,
    Map<String, Object?>? body,
  }) {
    final request = http.Request(
      method,
      _buildUri(segments, queryParameters: queryParameters),
    );
    request.headers.addAll(_baseHeaders());
    if (body != null) {
      request.headers['content-type'] = 'application/json; charset=utf-8';
      request.body = jsonEncode(body);
    }
    return request;
  }

  Future<Map<String, Object?>> _sendJson(
    String method,
    List<String> segments, {
    Map<String, Object?>? queryParameters,
    Map<String, Object?>? body,
  }) async {
    final decoded = await _sendRawJson(
      method,
      segments,
      queryParameters: queryParameters,
      body: body,
    );
    if (decoded is Map) {
      return JsonReaders.requireObjectMap(decoded);
    }
    throw const UpstreamError('Expected JSON object from fulfillment service.');
  }

  Future<Object?> _sendRawJson(
    String method,
    List<String> segments, {
    Map<String, Object?>? queryParameters,
    Map<String, Object?>? body,
  }) async {
    final response = await _send(
      _buildJsonRequest(
        method,
        segments,
        queryParameters: queryParameters,
        body: body,
      ),
    );
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _mapHttpError(response.statusCode, response.body);
    }
    if (response.body.isEmpty) {
      return const <String, Object?>{};
    }
    try {
      return jsonDecode(response.body);
    } on FormatException {
      throw const UpstreamError(
        'Fulfillment service returned invalid JSON response.',
      );
    }
  }

  Future<http.Response> _send(http.BaseRequest request) =>
      _serviceClient.send(request);

  DomainError _mapHttpError(int statusCode, String rawBody) {
    final summary = _serviceClient.formatHttpErrorMessage(statusCode, rawBody);
    return switch (statusCode) {
      400 => ValidationError(summary),
      401 => UnauthorizedError(summary),
      403 => ForbiddenError(summary),
      404 => NotFoundError(summary),
      409 => ConflictError(summary),
      429 => RateLimitError(summary),
      503 => ServiceUnavailableError(summary),
      _ => UpstreamError(summary),
    };
  }

  static List<Map<String, Object?>> _extractItemList(Object? decoded) {
    final Object? rawList;
    if (decoded is List) {
      rawList = decoded;
    } else if (decoded is Map && decoded['items'] is List) {
      rawList = decoded['items'];
    } else {
      throw const UpstreamError(
        'Expected JSON array or {"items": [...]} from fulfillment service.',
      );
    }
    try {
      return JsonReaders.objectList(rawList);
    } on FormatException {
      throw const UpstreamError(
        'Expected JSON object element in fulfillment response list.',
      );
    }
  }
}
