import 'package:meta/meta.dart';

import '_json_helpers.dart';

/// Provider metadata advertised by a fulfillment service.
@immutable
final class FulfillmentProviderInfo {
  const FulfillmentProviderInfo({
    required this.id,
    required this.name,
    required this.enabled,
    this.ecosystem,
  });

  factory FulfillmentProviderInfo.fromJson(Map<String, Object?> json) {
    return FulfillmentProviderInfo(
      id: JsonReaders.requireString(json, 'id'),
      name: JsonReaders.requireString(json, 'name'),
      enabled: JsonReaders.requireBool(json, 'enabled'),
      ecosystem: JsonReaders.optionalString(json, 'ecosystem'),
    );
  }

  final String id;
  final String name;
  final bool enabled;
  final String? ecosystem;

  Map<String, Object?> toJson() => <String, Object?>{
    'id': id,
    'name': name,
    'enabled': enabled,
    if (ecosystem != null) 'ecosystem': ecosystem,
  };
}

/// System status response returned by a Fulfillment Protocol v1 service.
@immutable
final class FulfillmentSystemStatus {
  const FulfillmentSystemStatus({
    required this.appName,
    required this.version,
    required this.mediaType,
    required this.capabilities,
    required this.providers,
  });

  factory FulfillmentSystemStatus.fromJson(Map<String, Object?> json) {
    return FulfillmentSystemStatus(
      appName: JsonReaders.requireString(json, 'appName'),
      version: JsonReaders.requireString(json, 'version'),
      mediaType: JsonReaders.requireString(json, 'mediaType'),
      capabilities: JsonReaders.stringList(json['capabilities']),
      providers: JsonReaders.objectList(json['providers'])
          .map(FulfillmentProviderInfo.fromJson)
          .toList(growable: false),
    );
  }

  final String appName;
  final String version;
  final String mediaType;
  final List<String> capabilities;
  final List<FulfillmentProviderInfo> providers;

  Map<String, Object?> toJson() => <String, Object?>{
    'appName': appName,
    'version': version,
    'mediaType': mediaType,
    'capabilities': capabilities,
    'providers': providers
        .map((provider) => provider.toJson())
        .toList(growable: false),
  };
}

/// Summary catalog item returned by browse/search endpoints.
@immutable
final class FulfillmentCatalogItem {
  const FulfillmentCatalogItem({
    required this.providerId,
    required this.externalId,
    this.canonicalUrl,
    required this.title,
    this.subtitle,
    this.creators = const <String>[],
    this.tags = const <String>[],
    this.language,
    required this.contentRating,
    this.coverRef,
    this.metrics = const <String, Object?>{},
  });

  factory FulfillmentCatalogItem.fromJson(Map<String, Object?> json) {
    return FulfillmentCatalogItem(
      providerId: JsonReaders.requireString(json, 'providerId'),
      externalId: JsonReaders.requireString(json, 'externalId'),
      canonicalUrl: JsonReaders.optionalString(json, 'canonicalUrl'),
      title: JsonReaders.requireString(json, 'title'),
      subtitle: JsonReaders.optionalString(json, 'subtitle'),
      creators: JsonReaders.stringList(json['creators']),
      tags: JsonReaders.stringList(json['tags']),
      language: JsonReaders.optionalString(json, 'language'),
      contentRating: JsonReaders.requireString(json, 'contentRating'),
      coverRef: JsonReaders.optionalString(json, 'coverRef'),
      metrics: JsonReaders.objectMap(json['metrics']),
    );
  }

  final String providerId;
  final String externalId;
  final String? canonicalUrl;
  final String title;
  final String? subtitle;
  final List<String> creators;
  final List<String> tags;
  final String? language;
  final String contentRating;
  final String? coverRef;
  final Map<String, Object?> metrics;

  Map<String, Object?> toJson() => <String, Object?>{
    'providerId': providerId,
    'externalId': externalId,
    if (canonicalUrl != null) 'canonicalUrl': canonicalUrl,
    'title': title,
    if (subtitle != null) 'subtitle': subtitle,
    'creators': creators,
    'tags': tags,
    if (language != null) 'language': language,
    'contentRating': contentRating,
    if (coverRef != null) 'coverRef': coverRef,
    'metrics': metrics,
  };
}

/// Full catalog detail including description, previews, and release metadata.
@immutable
final class FulfillmentCatalogDetail {
  const FulfillmentCatalogDetail({
    required this.providerId,
    required this.externalId,
    this.canonicalUrl,
    required this.title,
    this.subtitle,
    this.creators = const <String>[],
    this.tags = const <String>[],
    this.language,
    required this.contentRating,
    this.coverRef,
    this.metrics = const <String, Object?>{},
    this.description,
    this.previewRefs = const <String>[],
    this.audioPreviewRef,
    this.unitCount,
    this.releaseDate,
  });

  factory FulfillmentCatalogDetail.fromJson(Map<String, Object?> json) {
    return FulfillmentCatalogDetail(
      providerId: JsonReaders.requireString(json, 'providerId'),
      externalId: JsonReaders.requireString(json, 'externalId'),
      canonicalUrl: JsonReaders.optionalString(json, 'canonicalUrl'),
      title: JsonReaders.requireString(json, 'title'),
      subtitle: JsonReaders.optionalString(json, 'subtitle'),
      creators: JsonReaders.stringList(json['creators']),
      tags: JsonReaders.stringList(json['tags']),
      language: JsonReaders.optionalString(json, 'language'),
      contentRating: JsonReaders.requireString(json, 'contentRating'),
      coverRef: JsonReaders.optionalString(json, 'coverRef'),
      metrics: JsonReaders.objectMap(json['metrics']),
      description: JsonReaders.optionalString(json, 'description'),
      previewRefs: JsonReaders.stringList(json['previewRefs']),
      audioPreviewRef: JsonReaders.optionalString(json, 'audioPreviewRef'),
      unitCount: JsonReaders.optionalInt(json, 'unitCount'),
      releaseDate: JsonReaders.optionalString(json, 'releaseDate'),
    );
  }

  final String providerId;
  final String externalId;
  final String? canonicalUrl;
  final String title;
  final String? subtitle;
  final List<String> creators;
  final List<String> tags;
  final String? language;
  final String contentRating;
  final String? coverRef;
  final Map<String, Object?> metrics;
  final String? description;
  final List<String> previewRefs;
  final String? audioPreviewRef;
  final int? unitCount;
  final String? releaseDate;

  FulfillmentCatalogItem toSummary() => FulfillmentCatalogItem(
    providerId: providerId,
    externalId: externalId,
    canonicalUrl: canonicalUrl,
    title: title,
    subtitle: subtitle,
    creators: creators,
    tags: tags,
    language: language,
    contentRating: contentRating,
    coverRef: coverRef,
    metrics: metrics,
  );

  Map<String, Object?> toJson() => <String, Object?>{
    'providerId': providerId,
    'externalId': externalId,
    if (canonicalUrl != null) 'canonicalUrl': canonicalUrl,
    'title': title,
    if (subtitle != null) 'subtitle': subtitle,
    'creators': creators,
    'tags': tags,
    if (language != null) 'language': language,
    'contentRating': contentRating,
    if (coverRef != null) 'coverRef': coverRef,
    'metrics': metrics,
    if (description != null) 'description': description,
    'previewRefs': previewRefs,
    if (audioPreviewRef != null) 'audioPreviewRef': audioPreviewRef,
    if (unitCount != null) 'unitCount': unitCount,
    if (releaseDate != null) 'releaseDate': releaseDate,
  };
}

/// Candidate release returned by an indexer or fulfillment release search.
@immutable
final class FulfillmentReleaseCandidate {
  const FulfillmentReleaseCandidate({
    required this.guid,
    required this.indexerId,
    this.indexerName,
    required this.title,
    required this.sizeBytes,
    required this.protocol,
    this.seeders,
    this.ageDays,
    this.downloadUrl,
    this.infoUrl,
  });

  factory FulfillmentReleaseCandidate.fromJson(Map<String, Object?> json) {
    return FulfillmentReleaseCandidate(
      guid: JsonReaders.requireString(json, 'guid'),
      indexerId: JsonReaders.requireInt(json, 'indexerId'),
      indexerName: JsonReaders.optionalString(json, 'indexerName'),
      title: JsonReaders.requireString(json, 'title'),
      sizeBytes: JsonReaders.requireInt(json, 'sizeBytes'),
      protocol: JsonReaders.requireString(json, 'protocol'),
      seeders: JsonReaders.optionalInt(json, 'seeders'),
      ageDays: JsonReaders.optionalInt(json, 'ageDays'),
      downloadUrl: JsonReaders.optionalString(json, 'downloadUrl'),
      infoUrl: JsonReaders.optionalString(json, 'infoUrl'),
    );
  }

  final String guid;
  final int indexerId;
  final String? indexerName;
  final String title;
  final int sizeBytes;
  final String protocol;
  final int? seeders;
  final int? ageDays;
  final String? downloadUrl;
  final String? infoUrl;

  Map<String, Object?> toJson() => <String, Object?>{
    'guid': guid,
    'indexerId': indexerId,
    if (indexerName != null) 'indexerName': indexerName,
    'title': title,
    'sizeBytes': sizeBytes,
    'protocol': protocol,
    if (seeders != null) 'seeders': seeders,
    if (ageDays != null) 'ageDays': ageDays,
    if (downloadUrl != null) 'downloadUrl': downloadUrl,
    if (infoUrl != null) 'infoUrl': infoUrl,
  };
}

/// Explicit release selection overriding automatic indexer ranking.
@immutable
final class FulfillmentReleaseOverride {
  const FulfillmentReleaseOverride({
    required this.guid,
    required this.indexerId,
  });

  factory FulfillmentReleaseOverride.fromJson(Map<String, Object?> json) {
    return FulfillmentReleaseOverride(
      guid: JsonReaders.requireString(json, 'guid'),
      indexerId: JsonReaders.requireInt(json, 'indexerId'),
    );
  }

  final String guid;
  final int indexerId;

  Map<String, Object?> toJson() => <String, Object?>{
    'guid': guid,
    'indexerId': indexerId,
  };
}

/// Request payload dispatched from UniSeerr to a fulfillment service.
@immutable
final class FulfillmentRequestPayload {
  const FulfillmentRequestPayload({
    required this.externalId,
    this.providerId,
    this.sourceUrl,
    required this.title,
    this.creators = const <String>[],
    this.tags = const <String>[],
    required this.requestedBy,
    this.requestedByUserId,
    this.uniseerrRequestId,
    this.releaseOverride,
    this.options = const <String, Object?>{},
  });

  factory FulfillmentRequestPayload.fromJson(Map<String, Object?> json) {
    final overrideRaw = json['releaseOverride'];
    return FulfillmentRequestPayload(
      externalId: JsonReaders.requireString(json, 'externalId'),
      providerId: JsonReaders.optionalString(json, 'providerId'),
      sourceUrl: JsonReaders.optionalString(json, 'sourceUrl'),
      title: JsonReaders.requireString(json, 'title'),
      creators: JsonReaders.stringList(json['creators']),
      tags: JsonReaders.stringList(json['tags']),
      requestedBy: JsonReaders.requireString(json, 'requestedBy'),
      requestedByUserId: JsonReaders.optionalInt(json, 'requestedByUserId'),
      uniseerrRequestId: JsonReaders.optionalInt(json, 'uniseerrRequestId'),
      releaseOverride: overrideRaw is Map
          ? FulfillmentReleaseOverride.fromJson(
              JsonReaders.requireObjectMap(overrideRaw),
            )
          : null,
      options: JsonReaders.objectMap(json['options']),
    );
  }

  final String externalId;
  final String? providerId;
  final String? sourceUrl;
  final String title;
  final List<String> creators;
  final List<String> tags;
  final String requestedBy;
  final int? requestedByUserId;
  final int? uniseerrRequestId;
  final FulfillmentReleaseOverride? releaseOverride;
  final Map<String, Object?> options;

  Map<String, Object?> toJson() => <String, Object?>{
    'externalId': externalId,
    if (providerId != null) 'providerId': providerId,
    if (sourceUrl != null) 'sourceUrl': sourceUrl,
    'title': title,
    'creators': creators,
    'tags': tags,
    'requestedBy': requestedBy,
    if (requestedByUserId != null) 'requestedByUserId': requestedByUserId,
    if (uniseerrRequestId != null) 'uniseerrRequestId': uniseerrRequestId,
    if (releaseOverride != null) 'releaseOverride': releaseOverride!.toJson(),
    'options': options,
  };
}

/// Fulfillment job lifecycle state snapshot.
@immutable
final class FulfillmentJobStatus {
  const FulfillmentJobStatus({
    required this.remoteRequestId,
    required this.status,
    required this.progressPercent,
    required this.stage,
    this.message,
    this.error,
    this.libraryExternalId,
    this.updatedAt,
  });

  factory FulfillmentJobStatus.fromJson(Map<String, Object?> json) {
    return FulfillmentJobStatus(
      remoteRequestId: JsonReaders.requireString(json, 'remoteRequestId'),
      status: JsonReaders.requireString(json, 'status'),
      progressPercent: JsonReaders.requireDouble(json, 'progressPercent'),
      stage: JsonReaders.requireString(json, 'stage'),
      message: JsonReaders.optionalString(json, 'message'),
      error: JsonReaders.optionalString(json, 'error'),
      libraryExternalId: JsonReaders.optionalString(json, 'libraryExternalId'),
      updatedAt: JsonReaders.optionalString(json, 'updatedAt'),
    );
  }

  final String remoteRequestId;
  final String status;
  final double progressPercent;
  final String stage;
  final String? message;
  final String? error;
  final String? libraryExternalId;
  final String? updatedAt;

  Map<String, Object?> toJson() => <String, Object?>{
    'remoteRequestId': remoteRequestId,
    'status': status,
    'progressPercent': progressPercent,
    'stage': stage,
    if (message != null) 'message': message,
    if (error != null) 'error': error,
    if (libraryExternalId != null) 'libraryExternalId': libraryExternalId,
    if (updatedAt != null) 'updatedAt': updatedAt,
  };
}

/// Promoted library item reported by a fulfillment service.
@immutable
final class FulfillmentLibraryItem {
  const FulfillmentLibraryItem({
    required this.externalId,
    required this.providerId,
    required this.canonicalIds,
    required this.title,
    this.subtitle,
    required this.isAdult,
    this.mediaServerHint,
    this.capabilitiesState = const <String, Object?>{},
    required this.updatedAt,
  });

  factory FulfillmentLibraryItem.fromJson(Map<String, Object?> json) {
    return FulfillmentLibraryItem(
      externalId: JsonReaders.requireString(json, 'externalId'),
      providerId: JsonReaders.requireString(json, 'providerId'),
      canonicalIds: JsonReaders.stringMap(json['canonicalIds']),
      title: JsonReaders.requireString(json, 'title'),
      subtitle: JsonReaders.optionalString(json, 'subtitle'),
      isAdult: JsonReaders.requireBool(json, 'isAdult'),
      mediaServerHint: JsonReaders.optionalString(json, 'mediaServerHint'),
      capabilitiesState: JsonReaders.objectMap(json['capabilitiesState']),
      updatedAt: JsonReaders.requireString(json, 'updatedAt'),
    );
  }

  final String externalId;
  final String providerId;
  final Map<String, String> canonicalIds;
  final String title;
  final String? subtitle;
  final bool isAdult;
  final String? mediaServerHint;
  final Map<String, Object?> capabilitiesState;
  final String updatedAt;

  Map<String, Object?> toJson() => <String, Object?>{
    'externalId': externalId,
    'providerId': providerId,
    'canonicalIds': canonicalIds,
    'title': title,
    if (subtitle != null) 'subtitle': subtitle,
    'isAdult': isAdult,
    if (mediaServerHint != null) 'mediaServerHint': mediaServerHint,
    'capabilitiesState': capabilitiesState,
    'updatedAt': updatedAt,
  };
}

/// Post-promotion library action request (for example subtitle or rescan).
@immutable
final class FulfillmentActionRequest {
  const FulfillmentActionRequest({
    required this.action,
    this.parameters = const <String, Object?>{},
  });

  factory FulfillmentActionRequest.fromJson(Map<String, Object?> json) {
    return FulfillmentActionRequest(
      action: JsonReaders.requireString(json, 'action'),
      parameters: JsonReaders.objectMap(json['parameters']),
    );
  }

  final String action;
  final Map<String, Object?> parameters;

  Map<String, Object?> toJson() => <String, Object?>{
    'action': action,
    'parameters': parameters,
  };
}

/// Result returned after executing a library action.
@immutable
final class FulfillmentActionResult {
  const FulfillmentActionResult({
    required this.ok,
    this.message,
    this.data = const <String, Object?>{},
  });

  factory FulfillmentActionResult.fromJson(Map<String, Object?> json) {
    return FulfillmentActionResult(
      ok: JsonReaders.requireBool(json, 'ok'),
      message: JsonReaders.optionalString(json, 'message'),
      data: JsonReaders.objectMap(json['data']),
    );
  }

  final bool ok;
  final String? message;
  final Map<String, Object?> data;

  Map<String, Object?> toJson() => <String, Object?>{
    'ok': ok,
    if (message != null) 'message': message,
    'data': data,
  };
}

/// Webhook payload delivered from a fulfillment service to UniSeerr.
@immutable
final class FulfillmentWebhookEvent {
  const FulfillmentWebhookEvent({
    required this.instanceId,
    required this.remoteRequestId,
    this.uniseerrRequestId,
    required this.status,
    required this.progressPercent,
    required this.stage,
    this.error,
    this.libraryExternalId,
    required this.isAdult,
  });

  factory FulfillmentWebhookEvent.fromJson(Map<String, Object?> json) {
    return FulfillmentWebhookEvent(
      instanceId: JsonReaders.requireString(json, 'instanceId'),
      remoteRequestId: JsonReaders.requireString(json, 'remoteRequestId'),
      uniseerrRequestId: JsonReaders.optionalInt(json, 'uniseerrRequestId'),
      status: JsonReaders.requireString(json, 'status'),
      progressPercent: JsonReaders.requireDouble(json, 'progressPercent'),
      stage: JsonReaders.requireString(json, 'stage'),
      error: JsonReaders.optionalString(json, 'error'),
      libraryExternalId: JsonReaders.optionalString(json, 'libraryExternalId'),
      isAdult: JsonReaders.requireBool(json, 'isAdult'),
    );
  }

  final String instanceId;
  final String remoteRequestId;
  final int? uniseerrRequestId;
  final String status;
  final double progressPercent;
  final String stage;
  final String? error;
  final String? libraryExternalId;
  final bool isAdult;

  Map<String, Object?> toJson() => <String, Object?>{
    'instanceId': instanceId,
    'remoteRequestId': remoteRequestId,
    if (uniseerrRequestId != null) 'uniseerrRequestId': uniseerrRequestId,
    'status': status,
    'progressPercent': progressPercent,
    'stage': stage,
    if (error != null) 'error': error,
    if (libraryExternalId != null) 'libraryExternalId': libraryExternalId,
    'isAdult': isAdult,
  };
}
