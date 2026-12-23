import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:meta/meta.dart';

import '../errors/domain_errors.dart';
import '../security/secret_redactor.dart';
import '../security/service_http_client.dart';

/// Queue or history entry returned by SABnzbd.
@immutable
final class SabnzbdItem {
  const SabnzbdItem({
    required this.nzoId,
    required this.name,
    required this.status,
    required this.category,
    required this.progressPercent,
    this.storagePath,
    this.failMessage,
  });

  final String nzoId;
  final String name;
  final String status;
  final String category;
  final double progressPercent;
  final String? storagePath;
  final String? failMessage;
}

/// Client for SABnzbd's JSON HTTP API.
class SabnzbdClient {
  SabnzbdClient({
    required String baseUrl,
    required this._apiKey,
    http.Client? httpClient,
    SecretRedactor? redactor,
    Duration timeout = const Duration(seconds: 30),
  }) : _serviceClient = ServiceHttpClient(
         baseUrl: baseUrl,
         serviceName: 'SABnzbd',
         httpClient: httpClient,
         redactor: redactor,
         timeout: timeout,
       ) {
    _serviceClient.redactor.register(_apiKey);
  }

  final String _apiKey;
  final ServiceHttpClient _serviceClient;

  /// Verifies connectivity and API key authentication against SABnzbd.
  Future<bool> testConnection() async {
    final json = await _call(<String, String>{'mode': 'version'});
    final version = json['version'];
    if (version is String && version.isNotEmpty) {
      return true;
    }
    throw const UpstreamError(
      'SABnzbd returned an unexpected version payload.',
    );
  }

  /// Enqueues an NZB URL into SABnzbd and returns the assigned `nzo_id`.
  Future<String> addUrl({
    required String nzbUrl,
    required String category,
    String? nzbName,
  }) async {
    final json = await _call(<String, String>{
      'mode': 'addurl',
      'name': nzbUrl,
      'cat': category,
      if (nzbName != null && nzbName.isNotEmpty) 'nzbname': nzbName,
    });
    final status = json['status'];
    if (status == false) {
      final error = json['error'];
      throw UpstreamError(
        'SABnzbd rejected NZB URL: ${_serviceClient.redactor.redactString('$error')}',
      );
    }
    final nzoIds = json['nzo_ids'];
    if (nzoIds is List && nzoIds.isNotEmpty && nzoIds.first is String) {
      return nzoIds.first as String;
    }
    throw const UpstreamError('SABnzbd did not return an nzo_id.');
  }

  /// Lists active queue entries, optionally filtered by [category].
  Future<List<SabnzbdItem>> getQueue({String? category}) async {
    final json = await _call(<String, String>{
      'mode': 'queue',
      if (category != null && category.isNotEmpty) 'cat': category,
    });
    final queue = json['queue'];
    if (queue is! Map) {
      throw const UpstreamError('SABnzbd returned invalid queue payload.');
    }
    final slots = queue['slots'];
    if (slots is! List) {
      return const <SabnzbdItem>[];
    }

    final items = <SabnzbdItem>[];
    for (final rawSlot in slots) {
      if (rawSlot is! Map) {
        continue;
      }
      final nzoId = rawSlot['nzo_id'];
      if (nzoId is! String) {
        continue;
      }
      final itemCategory = rawSlot['cat'] is String
          ? rawSlot['cat'] as String
          : '';
      if (category != null &&
          category.isNotEmpty &&
          itemCategory.toLowerCase() != category.toLowerCase()) {
        continue;
      }
      final rawPercent = rawSlot['percentage'];
      final progress = rawPercent is num
          ? rawPercent.toDouble()
          : double.tryParse('$rawPercent') ?? 0;
      items.add(
        SabnzbdItem(
          nzoId: nzoId,
          name: rawSlot['filename'] is String
              ? rawSlot['filename'] as String
              : '',
          status: rawSlot['status'] is String
              ? rawSlot['status'] as String
              : 'unknown',
          category: itemCategory,
          progressPercent: progress,
        ),
      );
    }
    return items;
  }

  /// Lists recent history entries, optionally filtered by [category].
  Future<List<SabnzbdItem>> getHistory({
    String? category,
    int limit = 30,
  }) async {
    final json = await _call(<String, String>{
      'mode': 'history',
      'limit': '$limit',
      if (category != null && category.isNotEmpty) 'cat': category,
    });
    final history = json['history'];
    if (history is! Map) {
      throw const UpstreamError('SABnzbd returned invalid history payload.');
    }
    final slots = history['slots'];
    if (slots is! List) {
      return const <SabnzbdItem>[];
    }

    final items = <SabnzbdItem>[];
    for (final rawSlot in slots) {
      if (rawSlot is! Map) {
        continue;
      }
      final nzoId = rawSlot['nzo_id'];
      if (nzoId is! String) {
        continue;
      }
      final itemCategory = rawSlot['category'] is String
          ? rawSlot['category'] as String
          : '';
      if (category != null &&
          category.isNotEmpty &&
          itemCategory.toLowerCase() != category.toLowerCase()) {
        continue;
      }
      final status = rawSlot['status'] is String
          ? rawSlot['status'] as String
          : 'unknown';
      final storage =
          rawSlot['storage'] is String &&
              (rawSlot['storage'] as String).isNotEmpty
          ? rawSlot['storage'] as String
          : null;
      final failMessage =
          rawSlot['fail_message'] is String &&
              (rawSlot['fail_message'] as String).isNotEmpty
          ? rawSlot['fail_message'] as String
          : null;
      items.add(
        SabnzbdItem(
          nzoId: nzoId,
          name: rawSlot['name'] is String ? rawSlot['name'] as String : '',
          status: status,
          category: itemCategory,
          progressPercent: status.toLowerCase() == 'completed' ? 100 : 0,
          storagePath: storage,
          failMessage: failMessage,
        ),
      );
    }
    return items;
  }

  /// Releases underlying HTTP client resources if owned by this instance.
  void close() => _serviceClient.close();

  Future<Map<String, Object?>> _call(Map<String, String> parameters) async {
    final uri = _serviceClient.buildUri(
      '/api',
      queryParameters: <String, String>{
        ...parameters,
        'output': 'json',
        'apikey': _apiKey,
      },
    );

    final response = await _serviceClient.send(
      http.Request('GET', uri)..headers['accept'] = 'application/json',
    );

    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw UpstreamError(
        _serviceClient.formatHttpErrorMessage(
          response.statusCode,
          response.body,
        ),
      );
    }

    final Object? decoded;
    try {
      decoded = jsonDecode(response.body);
    } on FormatException {
      throw const UpstreamError('SABnzbd returned invalid JSON.');
    }
    if (decoded is! Map) {
      throw const UpstreamError('Expected JSON object from SABnzbd.');
    }
    return Map<String, Object?>.from(decoded);
  }
}
