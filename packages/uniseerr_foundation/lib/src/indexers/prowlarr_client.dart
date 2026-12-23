import 'dart:convert';

import 'package:http/http.dart' as http;

import '../errors/domain_errors.dart';
import '../fulfillment/fulfillment_models.dart';
import '../security/secret_redactor.dart';
import '../security/service_http_client.dart';

/// Client for searching and grabbing releases through Prowlarr's v1 API.
///
/// Always encodes category and indexer filters as repeated query parameters
/// (for example `categories=7030&categories=6000`) as required by Prowlarr.
class ProwlarrClient {
  ProwlarrClient({
    required String baseUrl,
    required this._apiKey,
    http.Client? httpClient,
    SecretRedactor? redactor,
    Duration timeout = const Duration(seconds: 30),
  }) : _serviceClient = ServiceHttpClient(
         baseUrl: baseUrl,
         serviceName: 'Prowlarr',
         httpClient: httpClient,
         redactor: redactor,
         timeout: timeout,
       ) {
    _serviceClient.redactor.register(_apiKey);
  }

  final String _apiKey;
  final ServiceHttpClient _serviceClient;

  /// Verifies connectivity and API key authentication against Prowlarr.
  Future<bool> testConnection() async {
    final response = await _send(
      http.Request('GET', _buildUri('/api/v1/system/status'))
        ..headers.addAll(_baseHeaders()),
    );
    if (response.statusCode == 200) {
      return true;
    }
    throw _mapError(response.statusCode, response.body);
  }

  /// Searches Prowlarr releases using repeated `categories` and `indexerIds`
  /// query parameters, returning candidates ranked Usenet-first when
  /// [preferUsenet] is `true`, then by seeders descending, then size
  /// descending.
  Future<List<FulfillmentReleaseCandidate>> search({
    required String query,
    List<int> categories = const <int>[],
    List<int> indexerIds = const <int>[],
    int limit = 100,
    bool preferUsenet = true,
  }) async {
    final queryParameters = <String, Object>{
      'query': query,
      'type': 'search',
      'limit': '$limit',
      if (categories.isNotEmpty)
        'categories': categories.map((id) => '$id').toList(growable: false),
      if (indexerIds.isNotEmpty)
        'indexerIds': indexerIds.map((id) => '$id').toList(growable: false),
    };

    final uri = _buildUri('/api/v1/search', queryParameters: queryParameters);
    final response = await _send(
      http.Request('GET', uri)..headers.addAll(_baseHeaders()),
    );
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _mapError(response.statusCode, response.body);
    }

    final Object? decoded;
    try {
      decoded = jsonDecode(response.body);
    } on FormatException {
      throw const UpstreamError('Prowlarr returned invalid JSON.');
    }
    if (decoded is! List) {
      throw const UpstreamError('Expected JSON array from Prowlarr search.');
    }

    final candidates = <FulfillmentReleaseCandidate>[];
    for (final rawItem in decoded) {
      if (rawItem is! Map) {
        continue;
      }
      final map = Map<String, Object?>.from(rawItem);
      final guid = map['guid'];
      final indexerId = map['indexerId'];
      final title = map['title'];
      if (guid is! String || indexerId is! num || title is! String) {
        continue;
      }
      final sizeValue = map['size'];
      final protocolValue = map['protocol'];
      final seedersValue = map['seeders'];
      final ageValue = map['age'];
      candidates.add(
        FulfillmentReleaseCandidate(
          guid: guid,
          indexerId: indexerId.toInt(),
          indexerName: map['indexer'] is String
              ? map['indexer'] as String
              : null,
          title: title,
          sizeBytes: sizeValue is num ? sizeValue.toInt() : 0,
          protocol: protocolValue is String ? protocolValue : 'unknown',
          seeders: seedersValue is num ? seedersValue.toInt() : null,
          ageDays: ageValue is num ? ageValue.toInt() : null,
          downloadUrl: map['downloadUrl'] is String
              ? map['downloadUrl'] as String
              : null,
          infoUrl: map['infoUrl'] is String ? map['infoUrl'] as String : null,
        ),
      );
    }

    candidates.sort((left, right) {
      if (preferUsenet) {
        final leftUsenet = _isUsenet(left.protocol) ? 0 : 1;
        final rightUsenet = _isUsenet(right.protocol) ? 0 : 1;
        final protocolComparison = leftUsenet.compareTo(rightUsenet);
        if (protocolComparison != 0) {
          return protocolComparison;
        }
      }
      final seederComparison = (right.seeders ?? 0).compareTo(
        left.seeders ?? 0,
      );
      if (seederComparison != 0) {
        return seederComparison;
      }
      return right.sizeBytes.compareTo(left.sizeBytes);
    });

    return candidates;
  }

  /// Instructs Prowlarr to grab a release onto the configured download client.
  Future<void> grabRelease({
    required String guid,
    required int indexerId,
  }) async {
    final request = http.Request('POST', _buildUri('/api/v1/search'))
      ..headers.addAll(_baseHeaders())
      ..headers['content-type'] = 'application/json; charset=utf-8'
      ..body = jsonEncode(<String, Object>{
        'guid': guid,
        'indexerId': indexerId,
      });

    final response = await _send(request);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _mapError(response.statusCode, response.body);
    }
  }

  /// Releases underlying HTTP client resources if owned by this instance.
  void close() => _serviceClient.close();

  static bool _isUsenet(String protocol) {
    final normalized = protocol.trim().toLowerCase();
    return normalized == 'usenet' || normalized == 'nzb';
  }

  Map<String, String> _baseHeaders() => <String, String>{
    'x-api-key': _apiKey,
    'accept': 'application/json',
  };

  Uri _buildUri(String apiPath, {Map<String, Object>? queryParameters}) =>
      _serviceClient.buildUri(apiPath, queryParameters: queryParameters);

  Future<http.Response> _send(http.BaseRequest request) =>
      _serviceClient.send(request);

  DomainError _mapError(int statusCode, String rawBody) {
    final message = _serviceClient.formatHttpErrorMessage(statusCode, rawBody);
    return switch (statusCode) {
      401 => UnauthorizedError(message),
      403 => ForbiddenError(message),
      404 => NotFoundError(message),
      429 => RateLimitError(message),
      _ => UpstreamError(message),
    };
  }
}
