import 'dart:io';

import 'package:meta/meta.dart';

import 'url_policy.dart';

final RegExp _digitsOnly = RegExp(r'^\d+$');

/// Immutable IPv4 or IPv6 CIDR network block with IPv4-mapped IPv6 unwrapping.
@immutable
class CidrNetwork {
  const CidrNetwork._({
    required this.networkAddress,
    required this.prefixLength,
  });

  final InternetAddress networkAddress;
  final int prefixLength;

  /// Parses an IPv4 or IPv6 address or CIDR block (for example `10.0.0.0/8`,
  /// `192.168.1.1`, or `fd00::/8`). Throws [FormatException] on invalid syntax.
  factory CidrNetwork.parse(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      throw FormatException('CIDR network cannot be empty.', raw);
    }
    final parts = trimmed.split('/');
    if (parts.length > 2) {
      throw FormatException('Invalid CIDR notation: "$trimmed".', raw);
    }
    final rawAddress = parseIpAddress(parts[0]);
    if (rawAddress == null) {
      throw FormatException('Invalid IP address in CIDR: "$trimmed".', raw);
    }
    if (rawAddress.type != InternetAddressType.IPv4 &&
        rawAddress.type != InternetAddressType.IPv6) {
      throw FormatException('Unsupported address family: "$trimmed".', raw);
    }

    final maxBits = rawAddress.type == InternetAddressType.IPv4 ? 32 : 128;
    final int parsedPrefix;
    if (parts.length == 2) {
      final prefixText = parts[1].trim();
      if (!_digitsOnly.hasMatch(prefixText)) {
        throw FormatException('Invalid CIDR prefix length: "$trimmed".', raw);
      }
      final value = int.tryParse(prefixText);
      if (value == null || value < 0 || value > maxBits) {
        throw FormatException(
          'CIDR prefix length out of range (0..$maxBits): "$trimmed".',
          raw,
        );
      }
      parsedPrefix = value;
    } else {
      parsedPrefix = maxBits;
    }

    final unwrapped = unwrapIpv4MappedAddress(rawAddress);
    if (rawAddress.type == InternetAddressType.IPv6 &&
        unwrapped.type == InternetAddressType.IPv4 &&
        parsedPrefix >= 96) {
      return CidrNetwork._(
        networkAddress: unwrapped,
        prefixLength: parsedPrefix - 96,
      );
    }
    return CidrNetwork._(
      networkAddress: rawAddress,
      prefixLength: parsedPrefix,
    );
  }

  /// Returns `true` if [address] falls inside this CIDR block.
  bool contains(InternetAddress address) {
    final candidate = unwrapIpv4MappedAddress(address);
    if (candidate.type != networkAddress.type) {
      return false;
    }
    final networkBytes = networkAddress.rawAddress;
    final candidateBytes = candidate.rawAddress;
    if (networkBytes.length != candidateBytes.length) {
      return false;
    }

    final fullBytes = prefixLength ~/ 8;
    final remainingBits = prefixLength % 8;
    for (var index = 0; index < fullBytes; index++) {
      if (networkBytes[index] != candidateBytes[index]) {
        return false;
      }
    }
    if (remainingBits > 0) {
      final mask = (0xff << (8 - remainingBits)) & 0xff;
      if ((networkBytes[fullBytes] & mask) !=
          (candidateBytes[fullBytes] & mask)) {
        return false;
      }
    }
    return true;
  }

  @override
  String toString() => '${networkAddress.address}/$prefixLength';
}

/// Fail-closed policy governing which direct peer addresses are trusted to
/// supply forwarded client IP, host, and protocol headers.
@immutable
class TrustedProxyPolicy {
  TrustedProxyPolicy._({
    required this.isConfigured,
    required List<CidrNetwork> networks,
    required List<String> invalidEntries,
  }) : networks = List<CidrNetwork>.unmodifiable(networks),
       invalidEntries = List<String>.unmodifiable(invalidEntries);

  final bool isConfigured;
  final List<CidrNetwork> networks;
  final List<String> invalidEntries;

  /// Parses a comma-separated list of IP addresses or CIDR ranges.
  ///
  /// When [rawCsv] is non-empty and contains any invalid entry (or yields zero
  /// valid networks), [isTrusted] fails closed and returns `false` for all
  /// hosts.
  factory TrustedProxyPolicy.parse(String? rawCsv) {
    if (rawCsv == null || rawCsv.trim().isEmpty) {
      return TrustedProxyPolicy._(
        isConfigured: false,
        networks: const <CidrNetwork>[],
        invalidEntries: const <String>[],
      );
    }

    final networks = <CidrNetwork>[];
    final invalidEntries = <String>[];
    for (final segment in rawCsv.split(',')) {
      final trimmed = segment.trim();
      if (trimmed.isEmpty) {
        continue;
      }
      try {
        networks.add(CidrNetwork.parse(trimmed));
      } on FormatException {
        invalidEntries.add(trimmed);
      }
    }
    return TrustedProxyPolicy._(
      isConfigured: true,
      networks: networks,
      invalidEntries: invalidEntries,
    );
  }

  /// Returns `true` only when the policy is cleanly configured with valid
  /// networks and [host] parses as an IP inside one of [networks].
  bool isTrusted(String? host) {
    if (!isConfigured || invalidEntries.isNotEmpty || networks.isEmpty) {
      return false;
    }
    if (host == null || host.trim().isEmpty) {
      return false;
    }
    final address = parseIpAddress(host);
    if (address == null) {
      return false;
    }
    return networks.any((network) => network.contains(address));
  }
}

/// Extracts the effective client IP from [directHost] and all
/// `X-Forwarded-For` header lines using rightmost-untrusted-hop resolution.
///
/// Only trusts [forwardedForHeaderLines] when [policy.isTrusted(directHost)] is
/// `true`.
String extractClientIp({
  required String? directHost,
  required List<String> forwardedForHeaderLines,
  required TrustedProxyPolicy policy,
}) {
  final directAddress = directHost != null ? parseIpAddress(directHost) : null;
  final fallback = directAddress != null
      ? unwrapIpv4MappedAddress(directAddress).address
      : (directHost?.trim() ?? '');

  if (!policy.isTrusted(directHost)) {
    return fallback;
  }

  final hops = _flattenHeaderValues(forwardedForHeaderLines);
  if (hops.isEmpty) {
    return fallback;
  }

  String? leftmostValid;
  for (var index = hops.length - 1; index >= 0; index--) {
    final hop = hops[index];
    final parsed = parseIpAddress(hop);
    if (parsed == null) {
      return fallback;
    }
    final canonical = unwrapIpv4MappedAddress(parsed).address;
    leftmostValid = canonical;
    if (!policy.isTrusted(canonical)) {
      return canonical;
    }
  }
  return leftmostValid ?? fallback;
}

/// Determines the authoritative request origin.
///
/// Uses [publicBaseUrl] when configured (failing closed to `null` if invalid),
/// otherwise uses the rightmost forwarded host/protocol hops when [directHost]
/// is trusted by [policy], and otherwise normalizes [requestUri].
String? extractRequestOrigin({
  required Uri requestUri,
  required String? directHost,
  required List<String> forwardedHostLines,
  required List<String> forwardedProtocolLines,
  required TrustedProxyPolicy policy,
  String? publicBaseUrl,
}) {
  if (publicBaseUrl != null && publicBaseUrl.trim().isNotEmpty) {
    return normalizeOrigin(publicBaseUrl.trim());
  }

  final requestOriginCandidate = _originFromUri(requestUri);
  if (policy.isTrusted(directHost)) {
    final forwardedHosts = _flattenHeaderValues(forwardedHostLines);
    final forwardedProtocols = _flattenHeaderValues(forwardedProtocolLines);
    if (forwardedHosts.isNotEmpty || forwardedProtocols.isNotEmpty) {
      final protocol = forwardedProtocols.isNotEmpty
          ? forwardedProtocols.last.toLowerCase()
          : requestUri.scheme.toLowerCase();
      final fallbackHost = requestUri.host.contains(':')
          ? '[${requestUri.host}]'
          : requestUri.host;
      final fallbackAuthority = requestUri.hasPort
          ? '$fallbackHost:${requestUri.port}'
          : fallbackHost;
      final host = forwardedHosts.isNotEmpty
          ? forwardedHosts.last
          : fallbackAuthority;
      return normalizeOrigin('$protocol://$host');
    }
  }

  return normalizeOrigin(requestOriginCandidate);
}

/// Normalizes an IP address for rate-limit bucketing.
///
/// Unwraps IPv4-mapped IPv6 addresses to IPv4, preserves IPv4 and `::1`, and
/// masks all other IPv6 addresses to `/64` (`xxxx:xxxx:xxxx:xxxx::/64`).
String normalizeRateLimitIp(String rawIp) {
  final parsed = parseIpAddress(rawIp);
  if (parsed == null) {
    return rawIp.trim().toLowerCase();
  }
  final unwrapped = unwrapIpv4MappedAddress(parsed);
  if (unwrapped.type == InternetAddressType.IPv4) {
    return unwrapped.address;
  }
  final bytes = unwrapped.rawAddress;
  if (bytes.length != 16) {
    return unwrapped.address.toLowerCase();
  }
  var isLoopback = true;
  for (var index = 0; index < 15; index++) {
    if (bytes[index] != 0) {
      isLoopback = false;
      break;
    }
  }
  if (isLoopback && bytes[15] == 1) {
    return '::1';
  }
  final groups = List<String>.generate(4, (index) {
    final high = bytes[index * 2];
    final low = bytes[index * 2 + 1];
    final value = (high << 8) | low;
    return value.toRadixString(16).padLeft(4, '0');
  });
  return '${groups.join(':')}::/64';
}

List<String> _flattenHeaderValues(List<String> headerLines) {
  final values = <String>[];
  for (final line in headerLines) {
    for (final segment in line.split(',')) {
      final trimmed = segment.trim();
      if (trimmed.isNotEmpty) {
        values.add(trimmed);
      }
    }
  }
  return values;
}

String _originFromUri(Uri uri) {
  if (!uri.hasAuthority) {
    return uri.toString();
  }
  final userInfo = uri.userInfo.isNotEmpty ? '${uri.userInfo}@' : '';
  final host = uri.host.contains(':') ? '[${uri.host}]' : uri.host;
  final port = uri.hasPort ? ':${uri.port}' : '';
  return '${uri.scheme}://$userInfo$host$port';
}
