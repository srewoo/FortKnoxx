"""What the Java verifier knows about the JDK and the sanitizer libraries.

Data only. A call or name that is not covered here (and is not code of the
scanned project) is unknown, so a finding that depends on it is kept.
"""

from __future__ import annotations


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


# Simple name -> packages it may be imported from.
LIBRARY_PACKAGES: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(
        _words(
            "String StringBuilder StringBuffer Integer Long Double Float Boolean Character Byte Short "
            "Object Math System Objects Runtime ProcessBuilder Thread"
        ),
        ("java.lang",),
    ),
    **dict.fromkeys(
        _words("Arrays Collections List Set Map UUID Locale Date Random Optional Objects TimeUnit"),
        ("java.util",),
    ),
    **dict.fromkeys(
        _words(
            "File FileInputStream FileOutputStream FileReader FileWriter RandomAccessFile BufferedReader "
            "InputStreamReader InputStream OutputStream PrintWriter ByteArrayInputStream ByteArrayOutputStream"
        ),
        ("java.io",),
    ),
    **dict.fromkeys(_words("URL URI URLDecoder URLEncoder Socket ServerSocket"), ("java.net",)),
    **dict.fromkeys(_words("Paths Path Files"), ("java.nio.file",)),
    **dict.fromkeys(_words("StandardCharsets Charset"), ("java.nio.charset",)),
    **dict.fromkeys(_words("DriverManager ResultSet Statement Connection PreparedStatement"), ("java.sql",)),
    **dict.fromkeys(_words("SecureRandom"), ("java.security",)),
    **dict.fromkeys(_words("Pattern"), ("java.util.regex",)),
    **dict.fromkeys(_words("Cipher"), ("javax.crypto",)),
    **dict.fromkeys(_words("InitialDirContext SearchControls"), ("javax.naming",)),
    **dict.fromkeys(_words("XPathFactory XPathConstants"), ("javax.xml",)),
    **dict.fromkeys(_words("Cookie"), ("javax.servlet", "jakarta.servlet")),
    "Base64": ("java.util", "org.apache.commons.codec"),
    "ESAPI": ("org.owasp.esapi",),
    "Encoder": ("org.owasp.esapi",),
    "DefaultEncoder": ("org.owasp.esapi",),
    "Encode": ("org.owasp.encoder",),
    "StringEscapeUtils": ("org.apache.commons",),
    "HtmlUtils": ("org.springframework.web.util",),
}

# Static calls whose result is made only from their arguments.
STATIC_CALLS: dict[str, frozenset[str]] = {
    "String": _words("valueOf format join copyValueOf"),
    "Integer": _words("valueOf toString toHexString"),
    "Long": _words("valueOf toString"),
    "Double": _words("valueOf toString"),
    "Float": _words("valueOf toString"),
    "Boolean": _words("valueOf toString"),
    "Character": _words("valueOf toString toUpperCase toLowerCase"),
    "Math": _words("abs min max round floor ceil random pow sqrt"),
    "Arrays": _words("asList toString copyOf copyOfRange"),
    "List": _words("of"),
    "Set": _words("of"),
    "Map": _words("of"),
    "Objects": _words("requireNonNull toString"),
    "Paths": _words("get"),
    "Path": _words("of"),
    "Base64": _words("getEncoder getDecoder encodeBase64 decodeBase64 encodeBase64String"),
    "URLDecoder": _words("decode"),
    "URLEncoder": _words("encode"),
    "Runtime": _words("getRuntime"),
    "DriverManager": _words("getConnection"),
    "ESAPI": _words("encoder"),
    "XPathFactory": _words("newInstance"),
}

# Instance methods of JDK strings, builders, collections, number sources and
# JDBC handles: the result is made only from the receiver and the arguments.
INSTANCE_CALLS = _words(
    "toString substring charAt concat trim strip toUpperCase toLowerCase split replace replaceAll "
    "getBytes toCharArray intern append insert reverse format printf join valueOf get toArray "
    "length equals equalsIgnoreCase contains startsWith endsWith matches compareTo indexOf "
    "lastIndexOf isEmpty size hashCode getClass intValue longValue "
    "nextInt nextLong nextFloat nextDouble nextBoolean nextGaussian "
    "createStatement prepareStatement prepareCall newXPath encode decode encodeToString"
)
# Calls on those types that do not write into the arguments they are given.
READ_ONLY_CALLS = INSTANCE_CALLS | _words(
    "exec execute executeQuery executeUpdate executeLargeUpdate executeBatch addBatch command "
    "search evaluate compile write print println sendRedirect setString setAttribute add put push "
    "offer set addHeader setHeader putValue addAll putAll queryForList queryForMap queryForObject "
    "queryForRowSet query update"
)

# Calls after which the receiver (or the result) holds the very object it was
# handed, so it can be changed without naming the variable again.
STORING_CALLS = _words(
    "add addAll addFirst addLast addElement insertElementAt setElementAt set put putAll putIfAbsent "
    "push offer offerFirst offerLast setAttribute of ofNullable ofEntries entry asList copyOf nCopies "
    "singleton singletonList singletonMap requireNonNull requireNonNullElse unmodifiableList "
    "unmodifiableMap unmodifiableSet synchronizedList synchronizedMap "
    "merge compute computeIfAbsent computeIfPresent replace"
)

# Constructors that keep nothing but their arguments.
JDK_CTORS = _words(
    "String StringBuilder StringBuffer Integer Long Double Float Boolean Character Byte Short Object "
    "File FileInputStream FileOutputStream FileReader FileWriter RandomAccessFile BufferedReader "
    "InputStreamReader PrintWriter ByteArrayInputStream ByteArrayOutputStream URL URI Socket "
    "ServerSocket Date Random SecureRandom ProcessBuilder Cookie InitialDirContext SearchControls"
)

# Declared types whose methods are the JDK's own.
JDK_TYPES = _words(
    "String CharSequence StringBuilder StringBuffer Integer Long Double Float Boolean Character Byte "
    "Short Number int long double float boolean char byte short UUID List ArrayList LinkedList Vector "
    "Map HashMap LinkedHashMap TreeMap Hashtable Set HashSet File BufferedReader PrintWriter Random "
    "SecureRandom Connection Statement PreparedStatement CallableStatement Runtime ProcessBuilder "
    "DirContext InitialDirContext LdapContext XPath JdbcTemplate"
)
# Declared types that run the text handed to them, whatever their own origin.
SQL_HANDLES = _words(
    "Connection Statement PreparedStatement CallableStatement JdbcTemplate NamedParameterJdbcTemplate"
)
# Packages a type named in an import must come from to be read as the library's.
TYPE_ROOTS = ("java.", "javax.", "jakarta.", "org.springframework.")
# Class annotations that are known not to set a field from outside.
INERT_ANNOTATIONS = _words("SuppressWarnings Deprecated WebServlet WebFilter Slf4j Log4j2 Override")
# Values of these types cannot be changed by a method they are handed to.
IMMUTABLE_TYPES = _words(
    "String Integer Long Double Float Boolean Character Byte Short int long double float boolean char "
    "byte short UUID Locale"
)

# Name-only calls that yield a number or a boolean, when the method really is the JDK's.
STATIC_NARROWING: dict[str, frozenset[str]] = {
    "Integer": _words("parseInt"),
    "Long": _words("parseLong"),
    "Double": _words("parseDouble"),
    "Float": _words("parseFloat"),
    "Boolean": _words("parseBoolean"),
    "Objects": _words("equals hashCode isNull nonNull"),
    "UUID": _words("randomUUID"),
    "System": _words("nanoTime currentTimeMillis"),
}

# Escaper method -> the classes that provide it.
SANITIZER_OWNERS: tuple[tuple[str, frozenset[str]], ...] = (
    ("encodeFor", _words("Encoder DefaultEncoder")),
    ("htmlEscape", _words("HtmlUtils")),
    ("escape", _words("StringEscapeUtils")),
    ("for", _words("Encode")),
)


def sanitizer_owners(method: str) -> frozenset[str]:
    return next((owners for prefix, owners in SANITIZER_OWNERS if method.startswith(prefix)), frozenset())
