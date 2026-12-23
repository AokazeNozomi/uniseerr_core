import 'dart:io';

final RegExp _digitsOnly = RegExp(r'^\d+$');
final RegExp _whitespacePattern = RegExp(r'\s');
final RegExp _numericHostLabel = RegExp(r'^(?:0[xX][0-9a-fA-F]+|\d+)$');

/// Returns `true` if [input] contains any ASCII control character (`< 0x20` or
/// `0x7F`).
bool _containsControlCharacters(String input) {
  for (var index = 0; index < input.length; index++) {
    final codeUnit = input.codeUnitAt(index);
    if (codeUnit < 0x20 || codeUnit == 0x7f) {
      return true;
    }
  }
  return false;
}

/// Extracts the raw authority slice between `://` and the first `/`, `?`, or
/// `#`. Returns `null` if the URL does not contain `://`.
String? _extractRawAuthority(String rawUrl) {
  final schemeSeparator = rawUrl.indexOf('://');
  if (schemeSeparator < 0) {
    return null;
  }
  final start = schemeSeparator + 3;
  var end = rawUrl.length;
  for (final delimiter in const <String>['/', '?', '#']) {
    final index = rawUrl.indexOf(delimiter, start);
    if (index >= 0 && index < end) {
      end = index;
    }
  }
  return rawUrl.substring(start, end);
}

/// Validates and parses an explicit port in [rawAuthority] if present.
/// Returns `(-1, false)` if malformed.
(int?, bool) _parseExplicitPort(String rawAuthority) {
  final hostPort = rawAuthority;
  if (hostPort.startsWith('[')) {
    final closeBracket = hostPort.indexOf(']');
    if (closeBracket < 0) {
      return (null, false);
    }
    final remainder = hostPort.substring(closeBracket + 1);
    if (remainder.isEmpty) {
      return (null, true);
    }
    if (!remainder.startsWith(':')) {
      return (null, false);
    }
    final portText = remainder.substring(1);
    if (portText.isEmpty || !_digitsOnly.hasMatch(portText)) {
      return (null, false);
    }
    final port = int.tryParse(portText);
    if (port == null || port < 1 || port > 65535) {
      return (null, false);
    }
    return (port, true);
  }

  final colonIndex = hostPort.indexOf(':');
  if (colonIndex < 0) {
    return (null, true);
  }
  if (hostPort.indexOf(':', colonIndex + 1) >= 0) {
    // Unbracketed IPv6 literal is malformed in a URL authority.
    return (null, false);
  }
  final portText = hostPort.substring(colonIndex + 1);
  if (portText.isEmpty || !_digitsOnly.hasMatch(portText)) {
    return (null, false);
  }
  final port = int.tryParse(portText);
  if (port == null || port < 1 || port > 65535) {
    return (null, false);
  }
  return (port, true);
}

/// Parses an IPv4 or IPv6 literal (stripping optional square brackets and IPv6
/// zone identifier).
InternetAddress? parseIpAddress(String raw) {
  var candidate = raw.trim();
  if (candidate.isEmpty) {
    return null;
  }
  if (candidate.startsWith('[')) {
    if (!candidate.endsWith(']')) {
      return null;
    }
    candidate = candidate.substring(1, candidate.length - 1);
  }
  final zoneIndex = candidate.indexOf('%');
  if (zoneIndex >= 0) {
    candidate = candidate.substring(0, zoneIndex);
  }
  if (candidate.isEmpty) {
    return null;
  }
  return InternetAddress.tryParse(candidate);
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) into their IPv4
/// equivalent. Returns [address] unchanged otherwise.
InternetAddress unwrapIpv4MappedAddress(InternetAddress address) {
  if (address.type != InternetAddressType.IPv6) {
    return address;
  }
  final bytes = address.rawAddress;
  if (bytes.length != 16) {
    return address;
  }
  var isMappedPrefix = true;
  for (var index = 0; index < 10; index++) {
    if (bytes[index] != 0) {
      isMappedPrefix = false;
      break;
    }
  }
  if (isMappedPrefix && bytes[10] == 0xff && bytes[11] == 0xff) {
    return InternetAddress.fromRawAddress(bytes.sublist(12, 16));
  }
  return address;
}

bool _isAllNumericHost(String host) {
  final labels = host.split('.');
  if (labels.isEmpty) {
    return false;
  }
  return labels.every(_numericHostLabel.hasMatch);
}

/// Validates and normalizes an HTTP(S) origin (`scheme://host[:port]`).
///
/// Rejects control characters, backslashes, whitespace, userinfo (`user:pass@`),
/// invalid ports, malformed IPv6 brackets, and non-HTTP(S) schemes. Lowercases
/// scheme and host, re-brackets IPv6 literals, and strips default ports (`:80`
/// for `http`, `:443` for `https`). Returns `null` on any invalid input.
String? normalizeOrigin(String rawUrl) {
  final parsed = _parseStrictHttpUri(rawUrl);
  if (parsed == null) {
    return null;
  }
  final (uri, port) = parsed;
  final scheme = uri.scheme;
  final host = uri.host;
  final formattedHost = host.contains(':') ? '[$host]' : host;
  final isDefaultPort =
      port == null ||
      (scheme == 'http' && port == 80) ||
      (scheme == 'https' && port == 443);
  final portSegment = isDefaultPort ? '' : ':$port';
  return '$scheme://$formattedHost$portSegment';
}

/// Validates that [rawUrl] is a strictly formed public HTTP(S) URL.
///
/// Rejects control characters, backslashes, whitespace, userinfo, invalid ports,
/// non-HTTP(S) schemes (and `http` when [httpsOnly] is `true`), non-public IP
/// literals, shorthand numeric IPv4 literals, and hosts outside [allowedHosts]
/// when provided. Returns `null` if validation fails.
Uri? validatePublicHttpUrl(
  String rawUrl, {
  bool httpsOnly = false,
  Set<String>? allowedHosts,
  bool exactHostOnly = false,
}) {
  final parsed = _parseStrictHttpUri(rawUrl);
  if (parsed == null) {
    return null;
  }
  final (uri, port) = parsed;
  if (httpsOnly && uri.scheme != 'https') {
    return null;
  }

  final host = uri.host;
  final ipAddress = parseIpAddress(host);
  if (ipAddress != null) {
    if (!isPublicIpAddress(ipAddress)) {
      return null;
    }
  } else if (_isAllNumericHost(host)) {
    // Reject shorthand decimal, octal, or hexadecimal IPv4 encodings.
    return null;
  }

  if (allowedHosts != null) {
    if (allowedHosts.isEmpty) {
      return null;
    }
    final matched = allowedHosts.any((rawEntry) {
      final entry = rawEntry.trim().toLowerCase();
      final normalizedEntry = entry.endsWith('.')
          ? entry.substring(0, entry.length - 1)
          : entry;
      if (normalizedEntry.isEmpty ||
          normalizedEntry.startsWith('.') ||
          normalizedEntry.endsWith('.') ||
          normalizedEntry.contains('..')) {
        return false;
      }
      if (exactHostOnly || ipAddress != null) {
        return host == normalizedEntry;
      }
      return host == normalizedEntry || host.endsWith('.$normalizedEntry');
    });
    if (!matched) {
      return null;
    }
  }

  return uri.replace(scheme: uri.scheme, host: host, port: port);
}

(Uri, int?)? _parseStrictHttpUri(String rawUrl) {
  if (rawUrl.isEmpty ||
      _containsControlCharacters(rawUrl) ||
      rawUrl.contains(r'\') ||
      _whitespacePattern.hasMatch(rawUrl)) {
    return null;
  }
  final rawAuthority = _extractRawAuthority(rawUrl);
  if (rawAuthority == null ||
      rawAuthority.isEmpty ||
      rawAuthority.contains('@')) {
    return null;
  }
  final (port, portValid) = _parseExplicitPort(rawAuthority);
  if (!portValid) {
    return null;
  }
  final uri = Uri.tryParse(rawUrl);
  if (uri == null || !uri.hasScheme || !uri.hasAuthority) {
    return null;
  }
  final scheme = uri.scheme.toLowerCase();
  if (scheme != 'http' && scheme != 'https') {
    return null;
  }
  if (uri.userInfo.isNotEmpty || uri.host.isEmpty) {
    return null;
  }
  var host = uri.host.toLowerCase();
  if (host.contains(':')) {
    final parsedIpv6 = InternetAddress.tryParse(host);
    if (parsedIpv6 == null || parsedIpv6.type != InternetAddressType.IPv6) {
      return null;
    }
  } else {
    if (host.endsWith('.')) {
      host = host.substring(0, host.length - 1);
    }
    if (host.isEmpty ||
        host.startsWith('.') ||
        host.endsWith('.') ||
        host.contains('..')) {
      return null;
    }
  }
  return (uri.replace(scheme: scheme, host: host), port);
}

/// Returns `true` only if [address] is a globally routable public unicast IP
/// address.
///
/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) before evaluation and
/// rejects loopback, RFC1918, link-local, CGNAT/Tailscale (`100.64.0.0/10`),
/// unspecified (`0.0.0.0/8`, `::`), IPv4-compatible (`::/96`), unique-local
/// IPv6 (`fc00::/7`), site-local (`fec0::/10`), multicast, reserved/broadcast,
/// documentation, benchmarking, Teredo, 6to4, and NAT64 prefixes.
bool isPublicIpAddress(InternetAddress address) {
  final normalized = unwrapIpv4MappedAddress(address);
  final bytes = normalized.rawAddress;

  if (normalized.type == InternetAddressType.IPv4 && bytes.length == 4) {
    final a = bytes[0];
    final b = bytes[1];
    final c = bytes[2];

    if (a == 0) return false; // 0.0.0.0/8
    if (a == 10) return false; // 10.0.0.0/8
    if (a == 100 && b >= 64 && b <= 127) return false; // 100.64.0.0/10
    if (a == 127) return false; // 127.0.0.0/8
    if (a == 169 && b == 254) return false; // 169.254.0.0/16
    if (a == 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12
    if (a == 192 && b == 0 && c == 0) return false; // 192.0.0.0/24
    if (a == 192 && b == 0 && c == 2) return false; // 192.0.2.0/24
    if (a == 192 && b == 168) return false; // 192.168.0.0/16
    if (a == 198 && (b == 18 || b == 19)) return false; // 198.18.0.0/15
    if (a == 198 && b == 51 && c == 100) return false; // 198.51.100.0/24
    if (a == 203 && b == 0 && c == 113) return false; // 203.0.113.0/24
    if (a >= 224) return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
    return true;
  }

  if (normalized.type == InternetAddressType.IPv6 && bytes.length == 16) {
    // ::/96 (unspecified ::, loopback ::1, IPv4-compatible ::x.x.x.x)
    var isZero96Prefix = true;
    for (var index = 0; index < 12; index++) {
      if (bytes[index] != 0) {
        isZero96Prefix = false;
        break;
      }
    }
    if (isZero96Prefix) return false;

    // 100::/64 (discard-only)
    if (bytes[0] == 0x01 &&
        bytes[1] == 0x00 &&
        bytes[2] == 0x00 &&
        bytes[3] == 0x00 &&
        bytes[4] == 0x00 &&
        bytes[5] == 0x00 &&
        bytes[6] == 0x00 &&
        bytes[7] == 0x00) {
      return false;
    }

    // 64:ff9b::/96 (NAT64 well-known prefix)
    if (bytes[0] == 0x00 &&
        bytes[1] == 0x64 &&
        bytes[2] == 0xff &&
        bytes[3] == 0x9b &&
        bytes[4] == 0x00 &&
        bytes[5] == 0x00 &&
        bytes[6] == 0x00 &&
        bytes[7] == 0x00 &&
        bytes[8] == 0x00 &&
        bytes[9] == 0x00 &&
        bytes[10] == 0x00 &&
        bytes[11] == 0x00) {
      return false;
    }

    // 2001:0000::/32 (Teredo)
    if (bytes[0] == 0x20 &&
        bytes[1] == 0x01 &&
        bytes[2] == 0x00 &&
        bytes[3] == 0x00) {
      return false;
    }

    // 2001:db8::/32 (documentation)
    if (bytes[0] == 0x20 &&
        bytes[1] == 0x01 &&
        bytes[2] == 0x0d &&
        bytes[3] == 0xb8) {
      return false;
    }

    // 2002::/16 (6to4)
    if (bytes[0] == 0x20 && bytes[1] == 0x02) return false;

    // fc00::/7 (unique-local IPv6)
    if ((bytes[0] & 0xfe) == 0xfc) return false;

    // fe80::/10 (link-local)
    if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) return false;

    // fec0::/10 (deprecated site-local)
    if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0xc0) return false;

    // ff00::/8 (multicast)
    if (bytes[0] == 0xff) return false;

    return true;
  }

  return false;
}
