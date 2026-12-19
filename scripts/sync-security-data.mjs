#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const dataDir = path.join(repoRoot, 'packages', 'core', 'data');

/**
 * Reproducible offline security data generator (`retirejs-repo.json` + `nuclei-passive-rules.json`).
 * Zero runtime network dependency — keeps packaged desktop builds 100% Air-Gap ready.
 */
const RETIREJS_LIBRARIES = [
  { name: 'jQuery', extractors: ['jquery[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)', 'jQuery\\s+v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [3, 5, 0], severity: 'high', cve: 'CVE-2020-11022 / CVE-2020-11023', summary: 'DOM XSS via HTML/selector prefetches in jQuery < 3.5.0' },
  { name: 'jQuery UI', extractors: ['jquery-ui[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)', 'jQuery UI\\s+v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 13, 2], severity: 'medium', cve: 'CVE-2022-31160', summary: 'XSS in Checkboxradio widget label option in jQuery UI < 1.13.2' },
  { name: 'jQuery Migrate', extractors: ['jquery-migrate[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [3, 4, 0], severity: 'medium', cve: 'CVE-2020-11022', summary: 'Legacy jQuery DOM XSS surface via outdated migrate shim' },
  { name: 'Lodash', extractors: ['lodash[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)', '@license[\\s\\S]{0,40}Lodash\\s+(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 17, 21], severity: 'high', cve: 'CVE-2021-23337', summary: 'Prototype pollution & command injection in Lodash < 4.17.21' },
  { name: 'Underscore.js', extractors: ['underscore[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 13, 6], severity: 'high', cve: 'CVE-2021-23358', summary: 'Arbitrary code injection via template variable in Underscore < 1.13.6' },
  { name: 'Bootstrap', extractors: ['bootstrap(?:\\.bundle)?[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 3, 1], severity: 'medium', cve: 'CVE-2019-8331', summary: 'XSS in tooltip/popover data-template in Bootstrap < 4.3.1' },
  { name: 'AngularJS (1.x)', extractors: ['angular(?:\\.min)?[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 8, 3], severity: 'high', cve: 'CVE-2022-25844', summary: 'ReDoS / End-of-life XSS risks in AngularJS 1.x' },
  { name: 'Moment.js', extractors: ['moment[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [2, 29, 4], severity: 'high', cve: 'CVE-2022-31129', summary: 'ReDoS & path traversal in Moment.js < 2.29.4' },
  { name: 'Handlebars', extractors: ['handlebars[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 7, 7], severity: 'critical', cve: 'CVE-2021-23369', summary: 'Prototype pollution leading to RCE in Handlebars < 4.7.7' },
  { name: 'Mustache.js', extractors: ['mustache[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 2, 0], severity: 'medium', cve: 'RETIRE-MUSTACHE', summary: 'Legacy Mustache < 4.2.0 unescaped attribute exposure' },
  { name: 'Axios', extractors: ['axios[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 6, 0], severity: 'high', cve: 'CVE-2023-45857', summary: 'Cross-site request XSRF-TOKEN exposure in Axios < 1.6.0' },
  { name: 'DOMPurify', extractors: ['dompurify[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)', 'purify[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [2, 5, 0], severity: 'high', cve: 'CVE-2024-45801', summary: 'mXSS sanitizer bypasses reported in DOMPurify < 2.5.0' },
  { name: 'Marked', extractors: ['marked[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 0, 10], severity: 'high', cve: 'CVE-2022-21680', summary: 'ReDoS vulnerability in Marked < 4.0.10' },
  { name: 'Highlight.js', extractors: ['highlight\\.js[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [10, 4, 1], severity: 'medium', cve: 'CVE-2020-26237', summary: 'Prototype pollution in Highlight.js < 10.4.1' },
  { name: 'D3.js', extractors: ['d3[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [7, 0, 0], severity: 'medium', cve: 'CVE-2021-23445', summary: 'DOM injection / prototype hardening updates in D3 >= 7.0.0' },
  { name: 'Three.js', extractors: ['three[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)', 'three@0\\.(\\d+)\\.(\\d+)'], below: [0, 145, 0], severity: 'medium', cve: 'CVE-2020-28496', summary: 'ReDoS & legacy WebGL parser defects in old Three.js releases' },
  { name: 'Chart.js', extractors: ['chart\\.js[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [3, 9, 1], severity: 'low', cve: 'RETIRE-CHARTJS', summary: 'Outdated Chart.js release (< 3.9.1) missing canvas hardening' },
  { name: 'Socket.IO Client', extractors: ['socket\\.io[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 6, 2], severity: 'high', cve: 'CVE-2023-32695', summary: 'Uncaught exception DoS in Engine.IO / Socket.IO < 4.6.2' },
  { name: 'Vue.js (2.x EOL)', extractors: ['vue[-./@]v?(2)\\.(\\d+)\\.(\\d+)'], below: [3, 0, 0], severity: 'medium', cve: 'CVE-2024-9506', summary: 'End-of-life Vue 2.x client bundle exposed (ReDoS in template compiler)' },
  { name: 'React (Legacy < 18)', extractors: ['react(?:-dom)?[-./@]v?(1[0-7])\\.(\\d+)\\.(\\d+)'], below: [18, 0, 0], severity: 'low', cve: 'CVE-2018-6341', summary: 'Outdated React < 18 client bundle exposed in production HTML' },
  { name: 'Ember.js', extractors: ['ember[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 12, 0], severity: 'medium', cve: 'CVE-2019-16779', summary: 'XSS / out-of-support Ember.js release detected' },
  { name: 'Backbone.js', extractors: ['backbone[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 4, 1], severity: 'low', cve: 'RETIRE-BACKBONE', summary: 'Legacy Backbone.js bundle detected' },
  { name: 'Knockout.js', extractors: ['knockout[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [3, 5, 1], severity: 'medium', cve: 'CVE-2019-14862', summary: 'Client template XSS risk in Knockout < 3.5.1' },
  { name: 'CKEditor 4', extractors: ['ckeditor[-./@]v?(4)\\.(\\d+)\\.(\\d+)'], below: [5, 0, 0], severity: 'high', cve: 'CVE-2023-28439', summary: 'XSS vulnerability in CKEditor 4.x EOL branch' },
  { name: 'TinyMCE', extractors: ['tinymce[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [6, 8, 1], severity: 'high', cve: 'CVE-2024-29203', summary: 'XSS in TinyMCE HTML/iframe sanitization < 6.8.1' },
  { name: 'Quill', extractors: ['quill[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 3, 7], severity: 'high', cve: 'CVE-2021-3163', summary: 'XSS via custom attributes in Quill < 1.3.7' },
  { name: 'DataTables', extractors: ['datatables[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 13, 6], severity: 'high', cve: 'CVE-2021-23445', summary: 'HTML escape / XSS fix required for DataTables < 1.13.6' },
  { name: 'Select2', extractors: ['select2[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 0, 13], severity: 'medium', cve: 'CVE-2016-10744', summary: 'HTML rendering risk in legacy Select2 < 4.0.13' },
  { name: 'SweetAlert2', extractors: ['sweetalert2[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [11, 7, 0], severity: 'medium', cve: 'RETIRE-SWAL2', summary: 'Outdated SweetAlert2 release detected (< 11.7.0)' },
  { name: 'Leaflet', extractors: ['leaflet[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 9, 3], severity: 'low', cve: 'CVE-2021-3917', summary: 'Legacy Leaflet map library < 1.9.3 detected' },
  { name: 'Video.js', extractors: ['video\\.js[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [8, 0, 0], severity: 'medium', cve: 'CVE-2021-23414', summary: 'XSS via src track attributes in Video.js < 8.0.0' },
  { name: 'PDF.js', extractors: ['pdf\\.js[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)', 'pdfjs-dist[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [4, 2, 67], severity: 'critical', cve: 'CVE-2024-4367', summary: 'Arbitrary JavaScript execution via malicious font Matrix in PDF.js < 4.2.67' },
  { name: 'Dojo Toolkit', extractors: ['dojo[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 16, 4], severity: 'high', cve: 'CVE-2021-23450', summary: 'Prototype pollution in Dojo < 1.16.4' },
  { name: 'YUI', extractors: ['yui[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [3, 18, 2], severity: 'high', cve: 'CVE-2013-4942', summary: 'Archived/EOL YUI client bundle exposed with known Flash/DOM XSS' },
  { name: 'Prototype.js', extractors: ['prototype[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 7, 4], severity: 'high', cve: 'RETIRE-PROTOTYPEJS', summary: 'Legacy Prototype.js < 1.7.4 extends Object/Array prototypes unsafely' },
  { name: 'Zepto.js', extractors: ['zepto[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 2, 1], severity: 'medium', cve: 'RETIRE-ZEPTO', summary: 'Legacy Zepto.js bundle with unpatched DOM helpers' },
  { name: 'Plupload', extractors: ['plupload[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [2, 3, 9], severity: 'high', cve: 'CVE-2021-23562', summary: 'File upload XSS / CSRF surface in Plupload < 2.3.9' },
  { name: 'MooTools', extractors: ['mootools[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 6, 1], severity: 'high', cve: 'RETIRE-MOOTOOLS', summary: 'Unmaintained MooTools release exposed with prototype extension issues' },
  { name: 'markdown-it', extractors: ['markdown-it[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [12, 3, 2], severity: 'high', cve: 'CVE-2022-21670', summary: 'ReDoS vulnerability in markdown-it < 12.3.2' },
  { name: 'PrismJS', extractors: ['prismjs[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)', 'prism[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 27, 0], severity: 'high', cve: 'CVE-2022-23647', summary: 'ReDoS vulnerability in PrismJS < 1.27.0' },
  { name: 'MathJax', extractors: ['mathjax[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [3, 2, 0], severity: 'medium', cve: 'CVE-2021-23440', summary: 'XSS surface via untrusted macros in MathJax < 3.2.0' },
  { name: 'Dropzone.js', extractors: ['dropzone[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [5, 9, 3], severity: 'medium', cve: 'RETIRE-DROPZONE', summary: 'Legacy Dropzone < 5.9.3 MIME type spoofing edge cases' },
  { name: 'FullCalendar', extractors: ['fullcalendar[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [5, 11, 0], severity: 'medium', cve: 'CVE-2021-3765', summary: 'HTML event title XSS surface in FullCalendar < 5.11.0' },
  { name: 'Plotly.js', extractors: ['plotly[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [2, 16, 1], severity: 'high', cve: 'CVE-2022-25937', summary: 'Prototype pollution in Plotly.js < 2.16.1' },
  { name: 'SWFObject', extractors: ['swfobject[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [2, 3, 0], severity: 'high', cve: 'CVE-2013-2249', summary: 'Deprecated Adobe Flash SWFObject DOM XSS surface' },
  { name: 'jPlayer', extractors: ['jplayer[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [2, 9, 2], severity: 'high', cve: 'CVE-2015-9236', summary: 'Flash fallback XSS in jPlayer < 2.9.2' },
  { name: 'Showdown', extractors: ['showdown[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [2, 0, 0], severity: 'high', cve: 'CVE-2021-41184', summary: 'Markdown HTML injection risks in Showdown < 2.0.0' },
  { name: 'Validator.js', extractors: ['validator[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [13, 9, 0], severity: 'high', cve: 'CVE-2021-3765', summary: 'URL validation bypass / ReDoS fixes in validator < 13.9.0' },
  { name: 'Moment Timezone', extractors: ['moment-timezone[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [0, 5, 35], severity: 'medium', cve: 'CVE-2022-31129', summary: 'Legacy moment-timezone relies on vulnerable Moment.js parser' },
  { name: 'Clipboard.js', extractors: ['clipboard[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [2, 0, 11], severity: 'low', cve: 'RETIRE-CLIPBOARD', summary: 'Outdated Clipboard.js < 2.0.11 lacking strict target cleanup' },
  { name: 'Blueimp File Upload', extractors: ['jquery\\.fileupload[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [10, 32, 0], severity: 'critical', cve: 'CVE-2018-9206', summary: 'Unauthenticated file upload hazard in blueimp jQuery File Upload' },
  { name: 'Velocity.js', extractors: ['velocity[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'], below: [1, 5, 2], severity: 'low', cve: 'RETIRE-VELOCITY', summary: 'Legacy Velocity.js < 1.5.2 jQuery/DOM animation shim' }
];

const NUCLEI_PASSIVE_RULES = [
  // Exposed dotfiles, repo artifacts & debug endpoints (strictly read-only GET/HEAD, zero mutating/exploit payloads)
  { id: 'CP-NUC-GIT-HEAD', type: 'probe', method: 'HEAD', path: '/.git/HEAD', severity: 'critical', title: 'Exposed Git repository HEAD (/.git/HEAD)', rec: 'Block /.git/ paths at CDN/web server immediately.', cwe: 'CWE-538', expectNonHtml: true },
  { id: 'CP-NUC-GIT-CONFIG', type: 'probe', method: 'GET', path: '/.git/config', severity: 'critical', title: 'Exposed Git configuration (/.git/config)', bodyMatch: '\\[core\\]', rec: 'Deny public reads to .git/config and rotate exposed remote tokens.', cwe: 'CWE-538' },
  { id: 'CP-NUC-ENV-FILE', type: 'probe', method: 'GET', path: '/.env', severity: 'critical', title: 'Publicly readable .env configuration file', bodyMatch: '(?:=|DB_|API_KEY|SECRET|TOKEN)', rec: 'Never serve .env inside web root; rotate all exposed keys immediately.', cwe: 'CWE-215', expectNonHtml: true },
  { id: 'CP-NUC-ENV-PROD', type: 'probe', method: 'GET', path: '/.env.production', severity: 'critical', title: 'Publicly readable .env.production file', bodyMatch: '(?:=|SECRET|KEY|URL)', rec: 'Remove .env* artifacts from public hosting.', cwe: 'CWE-215', expectNonHtml: true },
  { id: 'CP-NUC-ENV-LOCAL', type: 'probe', method: 'GET', path: '/.env.local', severity: 'critical', title: 'Publicly readable .env.local file', bodyMatch: '(?:=|SECRET|KEY|PASSWORD)', rec: 'Block dotfile access at reverse proxy.', cwe: 'CWE-215', expectNonHtml: true },
  { id: 'CP-NUC-SVN-ENTRIES', type: 'probe', method: 'HEAD', path: '/.svn/entries', severity: 'high', title: 'Exposed Subversion metadata (/.svn/entries)', rec: 'Block .svn metadata paths.', cwe: 'CWE-538', expectNonHtml: true },
  { id: 'CP-NUC-DS-STORE', type: 'probe', method: 'HEAD', path: '/.DS_Store', severity: 'low', title: 'Exposed macOS directory index (/.DS_Store)', rec: 'Strip .DS_Store from deployment artifacts.', cwe: 'CWE-538', expectNonHtml: true },
  { id: 'CP-NUC-HTACCESS', type: 'probe', method: 'HEAD', path: '/.htaccess', severity: 'medium', title: 'Readable server rewrite config (/.htaccess)', rec: 'Block external read access to .htaccess.', cwe: 'CWE-538', expectNonHtml: true },
  { id: 'CP-NUC-PHPINFO', type: 'probe', method: 'GET', path: '/phpinfo.php', severity: 'high', title: 'Exposed phpinfo() diagnostics page', bodyMatch: 'PHP Version', rec: 'Remove diagnostic phpinfo.php endpoints from production.', cwe: 'CWE-200' },
  { id: 'CP-NUC-ACTUATOR-ENV', type: 'probe', method: 'GET', path: '/actuator/env', severity: 'critical', title: 'Spring Boot /actuator/env publicly exposed', bodyMatch: 'activeProfiles|propertySources', rec: 'Restrict Spring Boot Actuator management endpoints.', cwe: 'CWE-200' },
  { id: 'CP-NUC-ACTUATOR-HEAP', type: 'probe', method: 'HEAD', path: '/actuator/heapdump', severity: 'critical', title: 'Spring Boot /actuator/heapdump reachable', rec: 'Disable public heapdump actuator endpoint immediately.', cwe: 'CWE-200', expectNonHtml: true },
  { id: 'CP-NUC-ACTUATOR-MAPPINGS', type: 'probe', method: 'GET', path: '/actuator/mappings', severity: 'medium', title: 'Spring Boot /actuator/mappings route map exposed', bodyMatch: 'dispatcherServlets', rec: 'Restrict actuator endpoints to internal network.', cwe: 'CWE-200' },
  { id: 'CP-NUC-SERVER-STATUS', type: 'probe', method: 'GET', path: '/server-status', severity: 'medium', title: 'Apache mod_status diagnostics publicly reachable', bodyMatch: 'Apache Server Status', rec: 'Restrict /server-status to localhost.', cwe: 'CWE-200' },
  { id: 'CP-NUC-DEBUG-VARS', type: 'probe', method: 'GET', path: '/debug/vars', severity: 'medium', title: 'Go expvar /debug/vars diagnostics exposed', bodyMatch: 'memstats|cmdline', rec: 'Never expose net/http/pprof or expvar on public listeners.', cwe: 'CWE-200' },
  { id: 'CP-NUC-DEBUG-PPROF', type: 'probe', method: 'HEAD', path: '/debug/pprof/', severity: 'high', title: 'Go pprof profiler publicly exposed', rec: 'Bind pprof mux exclusively to loopback.', cwe: 'CWE-200', expectNonHtml: true },
  { id: 'CP-NUC-GRAPHQL-GET', type: 'probe', method: 'GET', path: '/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D', severity: 'medium', title: 'GraphQL Introspection enabled publicly', bodyMatch: '__schema|queryType', rec: 'Disable GraphQL introspection in production environments.', cwe: 'CWE-200' },
  { id: 'CP-NUC-SWAGGER-JSON', type: 'probe', method: 'GET', path: '/swagger.json', severity: 'low', title: 'Public OpenAPI/Swagger schema (/swagger.json)', bodyMatch: '"swagger"|"openapi"', rec: 'Verify internal API specs require authentication if unintended.', cwe: 'CWE-200' },
  { id: 'CP-NUC-OPENAPI-JSON', type: 'probe', method: 'GET', path: '/openapi.json', severity: 'low', title: 'Public OpenAPI specification (/openapi.json)', bodyMatch: '"openapi"', rec: 'Confirm public exposure of OpenAPI spec is intentional.', cwe: 'CWE-200' },
  { id: 'CP-NUC-PACKAGE-JSON', type: 'probe', method: 'GET', path: '/package.json', severity: 'low', title: 'Root package.json served over HTTP', bodyMatch: '"dependencies"|"devDependencies"', rec: 'Avoid serving build manifests from public static root.', cwe: 'CWE-200' },
  { id: 'CP-NUC-COMPOSER-JSON', type: 'probe', method: 'GET', path: '/composer.json', severity: 'low', title: 'Root composer.json served over HTTP', bodyMatch: '"require"', rec: 'Serve only public assets from DocumentRoot.', cwe: 'CWE-200' },
  { id: 'CP-NUC-NPMRC', type: 'probe', method: 'GET', path: '/.npmrc', severity: 'critical', title: 'Exposed .npmrc token config', bodyMatch: '_authToken|registry=', rec: 'Remove .npmrc from static hosting and rotate npm tokens.', cwe: 'CWE-538', expectNonHtml: true },
  { id: 'CP-NUC-SOURCEMAP', type: 'probe', method: 'HEAD', path: '/main.js.map', severity: 'low', title: 'Production JavaScript source map exposed (/main.js.map)', rec: 'Keep .js.map files private or uploaded strictly to error trackers.', cwe: 'CWE-540', expectNonHtml: true },
  { id: 'CP-NUC-WP-JSON', type: 'probe', method: 'GET', path: '/wp-json/wp/v2/users', severity: 'low', title: 'WordPress REST API user enumeration enabled', bodyMatch: '"slug"|"avatar_urls"', rec: 'Disable public REST user listing if unintended.', cwe: 'CWE-200' },
  { id: 'CP-NUC-WEB-CONFIG', type: 'probe', method: 'GET', path: '/web.config', severity: 'medium', title: 'Exposed IIS web.config XML file', bodyMatch: '<configuration', rec: 'Deny direct HTTP retrieval of web.config.', cwe: 'CWE-538' },
  { id: 'CP-NUC-CONFIG-JSON', type: 'probe', method: 'GET', path: '/config.json', severity: 'low', title: 'Public config.json file reachable', bodyMatch: '(?:endpoint|apiKey|clientId)', rec: 'Ensure config.json holds zero sensitive secrets.', cwe: 'CWE-200' },
  { id: 'CP-NUC-METRICS', type: 'probe', method: 'GET', path: '/metrics', severity: 'medium', title: 'Prometheus /metrics endpoint publicly reachable', bodyMatch: '# HELP |process_cpu_seconds_total', rec: 'Protect /metrics behind internal scrape auth.', cwe: 'CWE-200' },

  // Passive HTTP header inspection rules (zero extra HTTP calls)
  { id: 'CP-NUC-HDR-SERVER-LEAK', type: 'header', header: 'server', pattern: '(?:Apache\\/\\d|nginx\\/\\d|PHP\\/\\d|Microsoft-IIS\\/\\d|Express)', severity: 'low', title: 'Web server software & exact version disclosed in Server header', rec: 'Strip detailed version tokens from the Server response header.', cwe: 'CWE-200' },
  { id: 'CP-NUC-HDR-XPOWEREDBY', type: 'header', header: 'x-powered-by', pattern: '.+', severity: 'low', title: 'Runtime stack disclosed via X-Powered-By header', rec: 'Disable X-Powered-By (e.g., `app.disable("x-powered-by")`).', cwe: 'CWE-200' },
  { id: 'CP-NUC-HDR-XASPNET', type: 'header', header: 'x-aspnet-version', pattern: '.+', severity: 'low', title: 'Framework version disclosed via X-AspNet-Version header', rec: 'Suppress X-AspNet-Version in production.', cwe: 'CWE-200' },
  { id: 'CP-NUC-HDR-CSP-UNSAFE-EVAL', type: 'header', header: 'content-security-policy', pattern: "unsafe-eval", severity: 'medium', title: 'CSP permits `unsafe-eval` script execution', rec: 'Remove `unsafe-eval` from Content-Security-Policy.', cwe: 'CWE-693' },
  { id: 'CP-NUC-HDR-CSP-UNSAFE-INLINE', type: 'header', header: 'content-security-policy', pattern: "script-src[^;]*'unsafe-inline'", severity: 'medium', title: 'CSP `script-src` allows `unsafe-inline` execution', rec: 'Adopt strict nonces or SHA-256 hashes instead of `unsafe-inline`.', cwe: 'CWE-693' },
  { id: 'CP-NUC-HDR-CSP-WILDCARD', type: 'header', header: 'content-security-policy', pattern: "script-src[^;]*\\*", severity: 'high', title: 'CSP `script-src` includes wildcard (`*`) origin', rec: 'Restrict script-src to explicit trusted origins or `\'self\'`.', cwe: 'CWE-693' },
  { id: 'CP-NUC-HDR-HSTS-WEAK', type: 'header', header: 'strict-transport-security', pattern: 'max-age=(?:0|[1-9]\\d{0,4})(?:$|;|\\s)', severity: 'low', title: 'HSTS max-age shorter than recommended 1 year (31536000s)', rec: 'Set Strict-Transport-Security `max-age=31536000; includeSubDomains`.', cwe: 'CWE-319' },
  { id: 'CP-NUC-HDR-XCTO-WRONG', type: 'header', header: 'x-content-type-options', pattern: '^(?!nosniff$).+', severity: 'low', title: 'Non-standard X-Content-Type-Options value', rec: 'Set `X-Content-Type-Options: nosniff`.', cwe: 'CWE-693' },
  { id: 'CP-NUC-HDR-ACAO-NULL', type: 'header', header: 'access-control-allow-origin', pattern: '^null$', severity: 'high', title: 'Dangerous `Access-Control-Allow-Origin: null` policy', rec: 'Never allow `null` origin (exploitable from sandboxed iframes).', cwe: 'CWE-942' },
  { id: 'CP-NUC-HDR-TIMING-ACAO', type: 'header', header: 'timing-allow-origin', pattern: '^\\*$', severity: 'low', title: 'Wildcard Timing-Allow-Origin header exposes high-res resource timing', rec: 'Restrict Timing-Allow-Origin if cross-origin timing privacy matters.', cwe: 'CWE-200' },

  // Passive HTML body inspection rules (zero extra HTTP calls)
  { id: 'CP-NUC-HTML-DIRLIST', type: 'html', pattern: '<title>\\s*Index of /[^<]*</title>', severity: 'medium', title: 'Web directory listing enabled (`Index of /`)', rec: 'Disable autoindex / directory browsing on web server.', cwe: 'CWE-548' },
  { id: 'CP-NUC-HTML-STACKTRACE-NODE', type: 'html', pattern: '(?:ReferenceError|TypeError|SyntaxError):[^<\\n]{3,120}\\n\\s+at\\s+[^<\\n]+:\\d+:\\d+', severity: 'medium', title: 'Raw Node.js stack trace rendered in HTTP response', rec: 'Disable detailed stack traces in production error handlers.', cwe: 'CWE-209' },
  { id: 'CP-NUC-HTML-STACKTRACE-PYTHON', type: 'html', pattern: 'Traceback \\(most recent call last\\):[\\s\\S]{0,300}File "', severity: 'medium', title: 'Raw Python traceback rendered in HTTP response', rec: 'Disable Flask/Django DEBUG mode in production.', cwe: 'CWE-209' },
  { id: 'CP-NUC-HTML-SQL-ERROR', type: 'html', pattern: '(?:SQLSTATE\\[\\w+\\]|PG::\\w+Error|You have an error in your SQL syntax|ORA-\\d{5})', severity: 'high', title: 'Database SQL error message reflected in HTTP response', rec: 'Catch database exceptions and render generic error responses.', cwe: 'CWE-209' },
  { id: 'CP-NUC-HTML-NEXT-DEV', type: 'html', pattern: '"buildId":"development"|__NEXT_DATA__[^>]*development', severity: 'low', title: 'Framework running in development mode in live response', rec: 'Deploy compiled production builds.', cwe: 'CWE-489' },
  { id: 'CP-NUC-HTML-MIXED-CONTENT', type: 'html', pattern: '<(?:script|iframe|link)[^>]+(?:src|href)=["\']http://(?!localhost|127\\.0\\.0\\.1)', severity: 'medium', title: 'Insecure HTTP asset loaded inside HTML page (Mixed Content risk)', rec: 'Load external scripts, stylesheets, and frames strictly over HTTPS.', cwe: 'CWE-319' },
  { id: 'CP-NUC-HTML-MISSING-SRI', type: 'html', pattern: '<script[^>]+src=["\']https://(?:cdn\\.jsdelivr|unpkg\\.com|cdnjs\\.cloudflare\\.com)[^"\']+["\'](?![^>]*\\bintegrity=)', severity: 'medium', title: 'Third-party CDN <script> loaded without Subresource Integrity (`integrity`)', rec: 'Add `integrity="sha384-..."` and `crossorigin="anonymous"` on external CDN scripts.', cwe: 'CWE-353' },
  { id: 'CP-NUC-HTML-TABNABBING', type: 'html', pattern: '<a[^>]+target=["\']_blank["\'](?![^>]*\\brel=["\'][^"\']*(?:noopener|noreferrer))', severity: 'low', title: 'External link uses `target="_blank"` without `rel="noopener noreferrer"`', rec: 'Include `rel="noopener noreferrer"` alongside `target="_blank"`.', cwe: 'CWE-1022' },
  { id: 'CP-NUC-HTML-FORM-HTTP', type: 'html', pattern: '<form[^>]+action=["\']http://(?!localhost|127\\.0\\.0\\.1)', severity: 'high', title: 'HTML form submits data over unencrypted `http://`', rec: 'Upgrade form submission action URLs to `https://`.', cwe: 'CWE-319' },
  { id: 'CP-NUC-HTML-PASSWORD-AUTOCOMPLETE', type: 'html', pattern: '<input[^>]+type=["\']password["\'](?![^>]*autocomplete=)', severity: 'low', title: 'Password input field omits explicit `autocomplete` attribute', rec: 'Specify `autocomplete="current-password"` or `autocomplete="new-password"`.', cwe: 'CWE-522' },
  { id: 'CP-NUC-HTML-INLINE-SECRET', type: 'html', pattern: '\\b(?:AIza[0-9A-Za-z\\-_]{35}|sk_live_[0-9A-Za-z]{24,}|ghp_[0-9A-Za-z]{36})\\b', severity: 'critical', title: 'Live secret token exposed directly in client HTML bundle', rec: 'Remove private API keys from frontend HTML/JS bundles and rotate immediately.', cwe: 'CWE-798' },
  { id: 'CP-NUC-HTML-SOURCEMAP-TAG', type: 'html', pattern: 'sourceMappingURL=[A-Za-z0-9_./-]+\\.map', severity: 'low', title: 'HTML inline script embeds sourceMappingURL pointer', rec: 'Strip public source map comments in production builds.', cwe: 'CWE-540' },
  { id: 'CP-NUC-HTML-DEBUG-COMMENT', type: 'html', pattern: '<!--[^>]*(?:TODO:|FIXME:|password\\s*=|secret\\s*=)[^>]*-->', severity: 'low', title: 'Sensitive developer HTML comment left in served markup', rec: 'Strip debug comments before serving production HTML.', cwe: 'CWE-615' },
  { id: 'CP-NUC-HTML-IFRAME-UNSANDBOXED', type: 'html', pattern: '<iframe[^>]+src=["\']https?://(?![^>]*\\bsandbox\\b)', severity: 'low', title: 'External <iframe> embedded without `sandbox` attribute', rec: 'Apply least-privilege `sandbox="..."` permissions to third-party iframes.', cwe: 'CWE-1021' },
  { id: 'CP-NUC-HTML-DOCWRITE', type: 'html', pattern: 'document\\.write\\s*\\(', severity: 'medium', title: 'Client markup invokes `document.write(...)` DOM sink', rec: 'Replace `document.write` with safe DOM APIs (`createElement`/`textContent`).', cwe: 'CWE-79' },
  { id: 'CP-NUC-HTML-EVAL-INLINE', type: 'html', pattern: '<script[^>]*>[\\s\\S]{0,600}\\b(?:eval|new Function)\\s*\\(', severity: 'medium', title: 'Inline page script uses dynamic `eval()` / `Function()`', rec: 'Eliminate dynamic JS evaluation in inline scripts.', cwe: 'CWE-95' },
  ...[
    ['CP-NUC-DOCKER-ENV', '/.dockerenv', 'HEAD', 'low', 'Exposed .dockerenv container marker'],
    ['CP-NUC-GIT-IGNORE', '/.gitignore', 'HEAD', 'low', 'Exposed .gitignore file'],
    ['CP-NUC-GIT-ATTRIBUTES', '/.gitattributes', 'HEAD', 'low', 'Exposed .gitattributes file'],
    ['CP-NUC-ENV-DEV', '/.env.development', 'GET', 'high', 'Publicly readable .env.development file', '^[A-Z_][A-Z0-9_]{1,40}\\s*='],
    ['CP-NUC-ENV-STAGING', '/.env.staging', 'GET', 'high', 'Publicly readable .env.staging file', '^[A-Z_][A-Z0-9_]{1,40}\\s*='],
    ['CP-NUC-ENV-BAK', '/.env.bak', 'GET', 'critical', 'Publicly readable .env.bak backup file', '^[A-Z_][A-Z0-9_]{1,40}\\s*='],
    ['CP-NUC-ENV-EXAMPLE', '/.env.example', 'GET', 'low', 'Public .env.example template served over HTTP', '^[A-Z_][A-Z0-9_]{1,40}\\s*='],
    ['CP-NUC-DOCKERFILE', '/Dockerfile', 'GET', 'low', 'Dockerfile served from web root', '^FROM\\s+'],
    ['CP-NUC-COMPOSE', '/docker-compose.yml', 'GET', 'medium', 'docker-compose.yml served publicly', '^services:'],
    ['CP-NUC-AWS-CREDS', '/.aws/credentials', 'GET', 'critical', 'Exposed AWS credentials file', 'aws_access_key_id\\s*='],
    ['CP-NUC-SSH-KEY', '/.ssh/id_rsa', 'GET', 'critical', 'Exposed SSH private key', 'BEGIN (?:RSA|OPENSSH|EC|DSA|PRIVATE) KEY'],
    ['CP-NUC-NETRC', '/.netrc', 'GET', 'critical', 'Exposed .netrc credentials file', '\\bmachine\\s+\\S+[\\s\\S]{0,160}\\bpassword\\s+\\S+'],
    ['CP-NUC-PYPIRC', '/.pypirc', 'GET', 'critical', 'Exposed .pypirc token file', '\\[(?:distutils|pypi|testpypi)\\][\\s\\S]{0,240}\\bpassword\\s*[:=]'],
    ['CP-NUC-TERRAFORM-STATE', '/terraform.tfstate', 'GET', 'critical', 'Exposed Terraform state file', 'terraform_version'],
    ['CP-NUC-KUBECONFIG', '/.kube/config', 'GET', 'critical', 'Exposed Kubernetes kubeconfig', 'clusters:'],
    ['CP-NUC-SQL-DUMP', '/dump.sql', 'HEAD', 'critical', 'Exposed SQL database dump (/dump.sql)'],
    ['CP-NUC-BACKUP-ZIP', '/backup.zip', 'HEAD', 'high', 'Exposed backup archive (/backup.zip)'],
    ['CP-NUC-WP-CONFIG-BAK', '/wp-config.php.bak', 'HEAD', 'critical', 'Exposed WordPress wp-config backup'],
    ['CP-NUC-WP-README', '/readme.html', 'GET', 'low', 'WordPress readme.html version disclosure', 'WordPress'],
    ['CP-NUC-XMLRPC', '/xmlrpc.php', 'HEAD', 'low', 'WordPress XML-RPC endpoint reachable'],
    ['CP-NUC-ACTUATOR-HEALTH', '/actuator/health', 'GET', 'low', 'Spring Boot /actuator/health exposed', 'status'],
    ['CP-NUC-ACTUATOR-INFO', '/actuator/info', 'GET', 'low', 'Spring Boot /actuator/info exposed', '\\{'],
    ['CP-NUC-ACTUATOR-BEANS', '/actuator/beans', 'GET', 'medium', 'Spring Boot /actuator/beans exposed', 'beans'],
    ['CP-NUC-ACTUATOR-METRICS', '/actuator/metrics', 'GET', 'medium', 'Spring Boot /actuator/metrics exposed', 'names'],
    ['CP-NUC-ACTUATOR-THREADDUMP', '/actuator/threaddump', 'HEAD', 'high', 'Spring Boot /actuator/threaddump exposed'],
    ['CP-NUC-SWAGGER-UI', '/swagger-ui.html', 'HEAD', 'low', 'Public Swagger UI endpoint reachable'],
    ['CP-NUC-API-DOCS', '/api-docs', 'GET', 'low', 'Public /api-docs OpenAPI endpoint', 'openapi|swagger'],
    ['CP-NUC-V1-OPENAPI', '/api/v1/openapi.json', 'GET', 'low', 'Public FastAPI/v1 OpenAPI schema', 'openapi'],
    ['CP-NUC-REDOC', '/redoc', 'HEAD', 'low', 'Public ReDoc documentation endpoint'],
    ['CP-NUC-GRAPHIQL', '/graphiql', 'HEAD', 'medium', 'Interactive GraphiQL IDE exposed'],
    ['CP-NUC-PLAYGROUND', '/playground', 'HEAD', 'low', 'Interactive API/GraphQL Playground exposed'],
    ['CP-NUC-HEALTHZ', '/healthz', 'GET', 'low', 'Health endpoint /healthz reachable', 'ok|healthy|status'],
    ['CP-NUC-READY', '/ready', 'GET', 'low', 'Readiness endpoint /ready reachable', 'ok|ready|status'],
    ['CP-NUC-ROBOTS', '/robots.txt', 'GET', 'low', 'robots.txt discloses sensitive paths', 'Disallow:\\s*/(?:admin|internal|private|secret)'],
    ['CP-NUC-SECURITY-TXT', '/.well-known/security.txt', 'GET', 'low', 'security.txt contact policy reachable', 'Contact:'],
    ['CP-NUC-CROSSDOMAIN', '/crossdomain.xml', 'GET', 'medium', 'Flash crossdomain.xml permissive policy', 'allow-access-from domain="\\*"'],
    ['CP-NUC-CLIENTACCESS', '/clientaccesspolicy.xml', 'GET', 'medium', 'Silverlight clientaccesspolicy.xml exposed', 'access-policy'],
    ['CP-NUC-HG-REQUIRES', '/.hg/requires', 'HEAD', 'high', 'Exposed Mercurial metadata (/.hg/requires)'],
    ['CP-NUC-CVS-ROOT', '/CVS/Root', 'HEAD', 'medium', 'Exposed CVS metadata (/CVS/Root)'],
    ['CP-NUC-YARN-LOCK', '/yarn.lock', 'HEAD', 'low', 'yarn.lock exposed from static root'],
    ['CP-NUC-PNPM-LOCK', '/pnpm-lock.yaml', 'HEAD', 'low', 'pnpm-lock.yaml exposed from static root'],
    ['CP-NUC-PACKAGE-LOCK', '/package-lock.json', 'HEAD', 'low', 'package-lock.json exposed from static root'],
    ['CP-NUC-GEMFILE-LOCK', '/Gemfile.lock', 'HEAD', 'low', 'Gemfile.lock exposed from static root'],
    ['CP-NUC-CARGO-TOML', '/Cargo.toml', 'HEAD', 'low', 'Cargo.toml exposed from static root'],
    ['CP-NUC-GO-MOD', '/go.mod', 'HEAD', 'low', 'go.mod exposed from static root'],
    ['CP-NUC-REQUIREMENTS', '/requirements.txt', 'HEAD', 'low', 'requirements.txt exposed from static root'],
    ['CP-NUC-ERROR-LOG', '/error.log', 'HEAD', 'high', 'Exposed server error.log file'],
    ['CP-NUC-DEBUG-LOG', '/debug.log', 'HEAD', 'high', 'Exposed debug.log file'],
    ['CP-NUC-NPM-DEBUG', '/npm-debug.log', 'HEAD', 'medium', 'Exposed npm-debug.log file'],
    ['CP-NUC-TRACE-AXD', '/trace.axd', 'HEAD', 'high', 'ASP.NET trace.axd diagnostics exposed'],
    ['CP-NUC-ELMAH-AXD', '/elmah.axd', 'HEAD', 'high', 'ASP.NET ELMAH error log exposed'],
    ['CP-NUC-STATUS-PAGE', '/status', 'GET', 'low', 'Service /status page discloses internals', 'uptime|version|memory'],
    ['CP-NUC-INFO-JSON', '/info.json', 'GET', 'low', 'Public info.json metadata endpoint', 'version|commit|sha'],
    ['CP-NUC-VERSION-JSON', '/version.json', 'GET', 'low', 'Public version.json build metadata', 'version|sha'],
    ['CP-NUC-BUILD-MANIFEST', '/_next/static/buildManifest.js', 'HEAD', 'low', 'Public Next.js build manifest'],
    ['CP-NUC-NGINX-STATUS', '/nginx_status', 'GET', 'medium', 'Nginx stub_status exposed', 'Active connections'],
    ['CP-NUC-SERVER-INFO', '/server-info', 'GET', 'medium', 'Apache mod_info exposed', 'Apache Server Information'],
    ['CP-NUC-CONSOLE', '/console', 'HEAD', 'high', 'Exposed interactive debug /console endpoint'],
    ['CP-NUC-ADMINER', '/adminer.php', 'HEAD', 'high', 'Exposed Adminer database admin interface'],
    ['CP-NUC-PHPMYADMIN', '/phpmyadmin/', 'HEAD', 'high', 'Exposed phpMyAdmin interface']
  ].map(([id, p, method, severity, title, bodyMatch]) => ({
    id,
    type: 'probe',
    method,
    path: p,
    severity,
    title,
    ...(bodyMatch ? { bodyMatch } : {}),
    ...(!/readme\.html|server-info/i.test(p) ? { expectNonHtml: true } : {}),
    rec: 'Restrict public HTTP access to internal artifacts and diagnostics.',
    cwe: severity === 'critical' || severity === 'high' ? 'CWE-538' : 'CWE-200'
  })),
  ...[
    ['CP-NUC-HDR-CORP-MISSING', 'cross-origin-resource-policy', '^$', 'low', 'Missing Cross-Origin-Resource-Policy header'],
    ['CP-NUC-HDR-COOP-MISSING', 'cross-origin-opener-policy', '^$', 'low', 'Missing Cross-Origin-Opener-Policy header'],
    ['CP-NUC-HDR-REFERRER-UNSAFE', 'referrer-policy', 'unsafe-url', 'medium', 'Referrer-Policy set to unsafe-url'],
    ['CP-NUC-HDR-XFRAME-ALLOWALL', 'x-frame-options', 'allowall', 'medium', 'X-Frame-Options uses deprecated ALLOWALL'],
    ['CP-NUC-HDR-XCONTENT-MISSING', 'x-content-type-options', '^$', 'low', 'Missing X-Content-Type-Options: nosniff'],
    ['CP-NUC-HDR-CACHE-SENSITIVE', 'cache-control', 'public', 'low', 'Public cache-control header present on dynamic response'],
    ['CP-NUC-HDR-VIA-LEAK', 'via', '.+', 'low', 'Proxy infrastructure disclosed in Via header'],
    ['CP-NUC-HDR-X-GENERATOR', 'x-generator', '.+', 'low', 'CMS/generator disclosed in X-Generator header'],
    ['CP-NUC-HDR-X-RUNTIME', 'x-runtime', '.+', 'low', 'Server timing disclosed via X-Runtime header'],
    ['CP-NUC-HDR-ALLOW-METHODS', 'access-control-allow-methods', '\\*', 'medium', 'CORS allows wildcard HTTP methods']
  ].map(([id, header, pattern, severity, title]) => ({
    id,
    type: 'header',
    header,
    pattern,
    severity,
    title,
    rec: 'Harden HTTP security response headers.',
    cwe: 'CWE-693'
  }))
];

const EXTRA_IAC_RULES = [
  { id: 'CP-IAC-DOCKER-012', target: 'dockerfile', severity: 'high', cwe: 'CWE-250', pattern: '^\\s*USER\\s+(?:root|0)\\s*$', title: 'Dockerfile explicitly switches back to root user', body: 'Running container processes as UID 0 expands blast radius after RCE.', rec: 'Drop privileges to a dedicated non-root USER.' },
  { id: 'CP-IAC-DOCKER-013', target: 'dockerfile', severity: 'medium', cwe: 'CWE-494', pattern: 'curl\\s+[^|]+\\|\\s*(?:ba)?sh', title: 'Dockerfile pipes remote curl script directly into shell', body: 'Unverified remote shell piping risks supply-chain tampering.', rec: 'Download, verify SHA-256 checksum, then execute.' },
  { id: 'CP-IAC-DOCKER-014', target: 'dockerfile', severity: 'low', cwe: 'CWE-1104', pattern: '^\\s*FROM\\s+[^\\s:@]+\\s*$', title: 'Dockerfile FROM omits explicit tag or SHA-256 digest', body: 'Untagged FROM defaults to mutable :latest.', rec: 'Pin explicit version tag and @sha256 digest.' },
  { id: 'CP-IAC-DOCKER-015', target: 'dockerfile', severity: 'medium', cwe: 'CWE-532', pattern: 'COPY\\s+\\.\\s+', title: 'Dockerfile uses broad COPY . . without .dockerignore guarantee', body: 'Copying the entire workspace risks baking .env or .git into image layers.', rec: 'Copy only required build artifacts and enforce .dockerignore.' },
  { id: 'CP-IAC-K8S-014', target: 'k8s', severity: 'high', cwe: 'CWE-250', pattern: 'privileged\\s*:\\s*true', title: 'Kubernetes container runs in privileged mode', body: 'Privileged containers share full Linux kernel access with the host node.', rec: 'Set securityContext.privileged: false.' },
  { id: 'CP-IAC-K8S-015', target: 'k8s', severity: 'high', cwe: 'CWE-250', pattern: 'runAsUser\\s*:\\s*0\\b', title: 'Kubernetes Pod explicitly runs as UID 0 (root)', body: 'Running pods as UID 0 bypasses least-privilege container isolation.', rec: 'Set runAsNonRoot: true and a non-zero runAsUser.' },
  { id: 'CP-IAC-K8S-016', target: 'k8s', severity: 'medium', cwe: 'CWE-284', pattern: 'hostPath\\s*:', title: 'Kubernetes Pod mounts hostPath filesystem volume', body: 'hostPath mounts expose node files/sockets to compromised pods.', rec: 'Use PersistentVolumeClaim or emptyDir instead of hostPath.' },
  { id: 'CP-IAC-K8S-017', target: 'k8s', severity: 'medium', cwe: 'CWE-284', pattern: 'docker\\.sock', title: 'Kubernetes manifest mounts host Docker socket', body: 'Mounting docker.sock grants cluster-node root takeover.', rec: 'Never mount docker.sock; use rootless BuildKit/Kaniko.' },
  { id: 'CP-IAC-K8S-018', target: 'k8s', severity: 'medium', cwe: 'CWE-693', pattern: 'seccompProfile[\\s\\S]{0,60}Unconfined', title: 'Kubernetes seccompProfile set to Unconfined', body: 'Unconfined seccomp disables syscall filtering.', rec: 'Use seccompProfile.type: RuntimeDefault.' },
  { id: 'CP-IAC-K8S-019', target: 'k8s', severity: 'high', cwe: 'CWE-269', pattern: 'cluster-admin', title: 'Kubernetes RBAC binds cluster-admin role', body: 'cluster-admin grants full unrestricted control over every namespace.', rec: 'Create scoped Role/ClusterRole bindings with minimal verbs.' },
  { id: 'CP-IAC-K8S-020', target: 'k8s', severity: 'low', cwe: 'CWE-284', pattern: 'type\\s*:\\s*LoadBalancer', title: 'Kubernetes Service exposes public LoadBalancer', body: 'Ensure public LoadBalancer services are intentional and WAF/TLS protected.', rec: 'Prefer ClusterIP behind an authenticated Ingress/Gateway.' },
  { id: 'CP-IAC-K8S-021', target: 'k8s', severity: 'medium', cwe: 'CWE-798', pattern: 'stringData\\s*:', title: 'Kubernetes Secret uses plaintext stringData in manifest', body: 'Committing literal Secret stringData to Git leaks credentials.', rec: 'Use ExternalSecrets / SealedSecrets / Vault CSI.' },
  { id: 'CP-IAC-TF-007', target: 'terraform', severity: 'high', cwe: 'CWE-284', pattern: '0\\.0\\.0\\.0/0', title: 'Terraform security group opens ingress to 0.0.0.0/0', body: 'World-open CIDR blocks expose internal ports to internet scanners.', rec: 'Restrict ingress cidr_blocks to corporate VPN/ALB subnets.' },
  { id: 'CP-IAC-TF-008', target: 'terraform', severity: 'high', cwe: 'CWE-311', pattern: 'encrypted\\s*=\\s*false', title: 'Terraform storage resource disables encryption at rest', body: 'Unencrypted disks/buckets/DBs violate compliance controls.', rec: 'Set encrypted = true with KMS CMK where required.' },
  { id: 'CP-IAC-TF-009', target: 'terraform', severity: 'medium', cwe: 'CWE-311', pattern: 'storage_encrypted\\s*=\\s*false', title: 'Terraform RDS disables storage_encrypted', body: 'Database volumes should always be encrypted at rest.', rec: 'Set storage_encrypted = true.' },
  { id: 'CP-IAC-TF-010', target: 'terraform', severity: 'high', cwe: 'CWE-284', pattern: 'acl\\s*=\\s*"public-read(?:-write)?"', title: 'Terraform S3 bucket configured with public ACL', body: 'Public S3 ACLs expose stored data to anonymous internet access.', rec: 'Enforce private ACL and aws_s3_bucket_public_access_block.' },
  { id: 'CP-IAC-TF-011', target: 'terraform', severity: 'medium', cwe: 'CWE-778', pattern: 'enable_deletion_protection\\s*=\\s*false', title: 'Terraform disables deletion protection on critical resource', body: 'Disabling deletion protection increases accidental outage risk.', rec: 'Enable deletion protection in production workspaces.' },
  { id: 'CP-IAC-TF-012', target: 'terraform', severity: 'high', cwe: 'CWE-295', pattern: 'min_tls_version\\s*=\\s*"TLS1_[01]"', title: 'Terraform allows deprecated TLS 1.0/1.1 protocol', body: 'TLS 1.0 and 1.1 are deprecated with known cryptographic weaknesses.', rec: 'Require min_tls_version = "TLS1_2" or higher.' },
  { id: 'CP-IAC-TF-013', target: 'terraform', severity: 'medium', cwe: 'CWE-778', pattern: 'http_tokens\\s*=\\s*"optional"', title: 'Terraform EC2 instance allows IMDSv1 (optional tokens)', body: 'IMDSv1 enables SSRF-to-IAM-credential theft.', rec: 'Enforce IMDSv2 by setting http_tokens = "required".' },
  { id: 'CP-IAC-TF-014', target: 'terraform', severity: 'medium', cwe: 'CWE-284', pattern: 'uniform_bucket_level_access\\s*=\\s*false', title: 'Terraform GCS disables uniform bucket-level access', body: 'Mixed object ACLs risk unintended public exposure.', rec: 'Enable uniform_bucket_level_access = true.' },
  { id: 'CP-IAC-TF-015', target: 'terraform', severity: 'high', cwe: 'CWE-284', pattern: 'allUsers|allAuthenticatedUsers', title: 'Terraform GCP IAM grants public allUsers/allAuthenticatedUsers access', body: 'Anonymous or any-Google-account bindings expose cloud resources.', rec: 'Scope IAM members to explicit service accounts or groups.' },
  { id: 'CP-IAC-TF-016', target: 'terraform', severity: 'medium', cwe: 'CWE-311', pattern: 'https_only\\s*=\\s*false', title: 'Terraform Azure App Service disables HTTPS-only enforcement', body: 'Cleartext HTTP allows session hijacking.', rec: 'Set https_only = true.' },
  { id: 'CP-IAC-GHA-001', target: 'gha', severity: 'critical', cwe: 'CWE-78', pattern: 'run:[\\s\\S]{0,160}\\$\\{\\{\\s*github\\.event\\.(?:issue|pull_request|comment)\\.(?:title|body)', title: 'GitHub Actions script injection via untrusted event context', body: 'Interpolating PR/issue text directly inside run: enables shell injection.', rec: 'Pass event values via env: variables and quote them safely.' },
  { id: 'CP-IAC-GHA-002', target: 'gha', severity: 'high', cwe: 'CWE-269', pattern: 'pull_request_target', title: 'GitHub Actions uses privileged pull_request_target trigger', body: 'Checking out untrusted fork code under pull_request_target exposes secrets.', rec: 'Use pull_request for fork builds; never checkout untrusted HEAD with write tokens.' },
  { id: 'CP-IAC-GHA-003', target: 'gha', severity: 'medium', cwe: 'CWE-269', pattern: 'permissions\\s*:\\s*write-all', title: 'GitHub Actions workflow requests write-all permissions', body: 'Overbroad GITHUB_TOKEN scopes expand supply-chain blast radius.', rec: 'Declare least-privilege per-scope permissions (contents: read).' },
  { id: 'CP-IAC-GHA-004', target: 'gha', severity: 'high', cwe: 'CWE-1104', pattern: 'uses:\\s*[^@\\s]+@(?:main|master|HEAD)\\b', title: 'GitHub Actions pins action to mutable branch ref', body: 'Floating branch refs allow upstream takeover into CI.', rec: 'Pin actions to an immutable 40-char commit SHA.' },
  { id: 'CP-IAC-GHA-005', target: 'gha', severity: 'high', cwe: 'CWE-494', pattern: 'uses:\\s*[^@\\s]+@v\\d+(?:\\.\\d+){0,2}\\s*$', title: 'GitHub Actions pins action to mutable tag instead of commit SHA', body: 'Mutable version tags can be force-pushed by compromised maintainers.', rec: 'Pin actions to immutable 40-char commit SHAs with version comments.' },
  { id: 'CP-IAC-GHA-006', target: 'gha', severity: 'medium', cwe: 'CWE-532', pattern: 'echo\\s+\\$?\\{\\{?\\s*secrets\\.', title: 'GitHub Actions echoes secret reference in shell command', body: 'Printing secrets risks leaking credentials via transformed output or logs.', rec: 'Never echo secret values in workflow logs.' },
  { id: 'CP-IAC-CFN-001', target: 'cloudformation', severity: 'high', cwe: 'CWE-284', pattern: 'PublicReadWrite|PublicRead', title: 'CloudFormation S3 bucket grants public access ACL', body: 'Public S3 ACLs expose objects to anonymous readers/writers.', rec: 'Set AccessControl to Private and enable PublicAccessBlockConfiguration.' },
  { id: 'CP-IAC-CFN-002', target: 'cloudformation', severity: 'high', cwe: 'CWE-311', pattern: 'StorageEncrypted\\s*:\\s*false', title: 'CloudFormation RDS disables storage encryption', body: 'Unencrypted RDS volumes risk data exposure at rest.', rec: 'Set StorageEncrypted: true.' },
  { id: 'CP-IAC-CFN-003', target: 'cloudformation', severity: 'high', cwe: 'CWE-284', pattern: 'CidrIp\\s*:\\s*0\\.0\\.0\\.0/0', title: 'CloudFormation SecurityGroup allows 0.0.0.0/0 ingress', body: 'Overly permissive ingress rules expose internal services.', rec: 'Restrict CidrIp to trusted CIDR blocks.' },
  { id: 'CP-IAC-CFN-004', target: 'cloudformation', severity: 'medium', cwe: 'CWE-295', pattern: 'ViewerProtocolPolicy\\s*:\\s*allow-all', title: 'CloudFormation CloudFront allows plaintext HTTP traffic', body: 'allow-all serves unencrypted HTTP without TLS redirect.', rec: 'Set ViewerProtocolPolicy: redirect-to-https.' },
  { id: 'CP-IAC-TF-017', target: 'terraform', severity: 'medium', cwe: 'CWE-778', pattern: 'logging\\s*\\{[\\s\\S]{0,40}enabled\\s*=\\s*false', title: 'Terraform disables resource access logging', body: 'Disabling audit logs hampers forensic investigation and incident response.', rec: 'Enable access/audit logging with appropriate retention.' },
  { id: 'CP-IAC-TF-018', target: 'terraform', severity: 'high', cwe: 'CWE-311', pattern: 'kms_key_id\\s*=\\s*""', title: 'Terraform uses empty KMS key ID for sensitive storage', body: 'Missing customer-managed KMS key weakens key rotation and separation of duties.', rec: 'Specify a dedicated KMS key ARN for sensitive data stores.' },
  { id: 'CP-IAC-TF-019', target: 'terraform', severity: 'medium', cwe: 'CWE-284', pattern: 'ipv6_cidr_blocks\\s*=\\s*\\["::/0"\\]', title: 'Terraform security group opens IPv6 ingress to ::/0', body: 'World-open IPv6 ingress exposes internal ports similarly to 0.0.0.0/0.', rec: 'Scope IPv6 ingress CIDRs to trusted ranges.' },
  { id: 'CP-IAC-COMP-006', target: 'compose', severity: 'high', cwe: 'CWE-250', pattern: 'privileged\\s*:\\s*true', title: 'Docker Compose service runs privileged: true', body: 'Privileged containers bypass cgroup/namespace isolation.', rec: 'Remove privileged: true and drop unneeded capabilities.' },
  { id: 'CP-IAC-DOCKER-016', target: 'dockerfile', severity: 'medium', cwe: 'CWE-732', pattern: 'chmod\\s+777\\b', title: 'Dockerfile applies world-writable chmod 777 permissions', body: 'World-writable binaries or directories allow privilege tampering.', rec: 'Apply least-privilege chmod permissions (e.g. 755 or 644).' },
  { id: 'CP-IAC-DOCKER-017', target: 'dockerfile', severity: 'high', cwe: 'CWE-250', pattern: 'ENTRYPOINT\\s+\\[\\s*"/bin/(?:ba)?sh"', title: 'Dockerfile uses interactive shell as container ENTRYPOINT', body: 'Shell entrypoints complicate signal handling and widen injection surfaces.', rec: 'Invoke the application binary directly in exec form.' },
  { id: 'CP-IAC-K8S-022', target: 'k8s', severity: 'medium', cwe: 'CWE-284', pattern: 'serviceAccountName\\s*:\\s*default\\b', title: 'Kubernetes workload uses default ServiceAccount', body: 'Shared default ServiceAccounts violate per-workload least privilege.', rec: 'Bind a dedicated ServiceAccount per workload.' },
  { id: 'CP-IAC-K8S-023', target: 'k8s', severity: 'medium', cwe: 'CWE-693', pattern: 'allowHTTP\\s*:\\s*true', title: 'Kubernetes Ingress allows plaintext HTTP traffic', body: 'Plaintext ingress exposes credentials and session tokens in transit.', rec: 'Enforce TLS redirect at Ingress controller.' },
  { id: 'CP-IAC-K8S-024', target: 'k8s', severity: 'high', cwe: 'CWE-250', pattern: 'shareProcessNamespace\\s*:\\s*true', title: 'Kubernetes Pod enables shareProcessNamespace', body: 'Shared PID namespace across containers weakens sidecar isolation.', rec: 'Disable shareProcessNamespace unless strictly needed for debugging.' },
  { id: 'CP-IAC-TF-020', target: 'terraform', severity: 'high', cwe: 'CWE-284', pattern: 'skip_final_snapshot\\s*=\\s*true', title: 'Terraform RDS skips final backup snapshot on destroy', body: 'Accidental deletion causes permanent unrecoverable data loss.', rec: 'Set skip_final_snapshot = false in production.' },
  { id: 'CP-IAC-TF-021', target: 'terraform', severity: 'medium', cwe: 'CWE-311', pattern: 'enable_http2\\s*=\\s*false', title: 'Terraform ALB disables HTTP/2 hardening', body: 'Legacy HTTP/1.1 only mode reduces transport efficiency and resilience.', rec: 'Keep enable_http2 = true unless legacy client compatibility requires otherwise.' },
  { id: 'CP-IAC-TF-022', target: 'terraform', severity: 'high', cwe: 'CWE-284', pattern: 'allow_blob_public_access\\s*=\\s*true', title: 'Terraform Azure Storage allows public blob access', body: 'Anonymous blob access risks leaking sensitive stored objects.', rec: 'Set allow_blob_public_access = false.' },
  { id: 'CP-IAC-TF-023', target: 'terraform', severity: 'medium', cwe: 'CWE-778', pattern: 'versioning\\s*\\{[\\s\\S]{0,40}enabled\\s*=\\s*false', title: 'Terraform S3 bucket disables object versioning', body: 'Without versioning, accidental or malicious overwrites are irreversible.', rec: 'Enable S3 versioning for critical buckets.' },
  { id: 'CP-IAC-TF-024', target: 'terraform', severity: 'high', cwe: 'CWE-311', pattern: 'node_to_node_encryption\\s*=\\s*false', title: 'Terraform disables node-to-node encryption', body: 'Plaintext inter-node traffic exposes cluster data inside VPCs.', rec: 'Enable node_to_node_encryption = true.' },
  { id: 'CP-IAC-K8S-025', target: 'k8s', severity: 'medium', cwe: 'CWE-732', pattern: 'fsGroup\\s*:\\s*0\\b', title: 'Kubernetes Pod sets fsGroup: 0 (root group)', body: 'Root fsGroup expands volume write privileges inside containers.', rec: 'Use a non-zero dedicated fsGroup.' },
  { id: 'CP-IAC-K8S-026', target: 'k8s', severity: 'high', cwe: 'CWE-284', pattern: 'externalIPs\\s*:', title: 'Kubernetes Service configures externalIPs (MITM risk)', body: 'externalIPs allows intercepting traffic routed to arbitrary node IPs (CVE-2020-8554).', rec: 'Disallow externalIPs via admission policy.' },
  { id: 'CP-IAC-DOCKER-018', target: 'dockerfile', severity: 'medium', cwe: 'CWE-269', pattern: 'chmod\\s+\\+s\\b', title: 'Dockerfile sets SUID/SGID bit on binary', body: 'SUID/SGID bits enable local privilege escalation paths inside containers.', rec: 'Avoid SUID binaries; use minimal Linux file capabilities only if required.' }
];

const EXTRA_SECRET_RULES = [
  ['CP-SEC-GLK-001', '1Password Secret Key', '\\b(A3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5})\\b', 3.4],
  ['CP-SEC-GLK-002', 'Age Secret Key', '\\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\\b', 3.6],
  ['CP-SEC-GLK-003', 'Airtable API Key', '\\b(pat[A-Za-z0-9]{14}\\.[0-9a-f]{64})\\b', 3.4],
  ['CP-SEC-GLK-004', 'Algolia Admin API Key', 'algolia[_-]?admin[_-]?(?:api)?[_-]?key\\s*[:=]\\s*[\'"]([a-f0-9]{32})[\'"]', 3.2],
  ['CP-SEC-GLK-005', 'Alibaba AccessKey ID', '\\b(LTAI[a-zA-Z0-9]{20})\\b', 3.2],
  ['CP-SEC-GLK-006', 'Asana Personal Access Token', 'asana[_-]?(?:pat|token)\\s*[:=]\\s*[\'"]([0-9]/[0-9]{16}:[a-f0-9]{32})[\'"]', 3.2],
  ['CP-SEC-GLK-007', 'Atlassian API Token', '\\b(ATATT3xFfGF0[A-Za-z0-9\\-_]{40,})\\b', 3.5],
  ['CP-SEC-GLK-008', 'Auth0 Client Secret', 'auth0[_-]?client[_-]?secret\\s*[:=]\\s*[\'"]([A-Za-z0-9\\-_]{32,})[\'"]', 3.5],
  ['CP-SEC-GLK-009', 'Cloudflare API Token', 'cloudflare[_-]?api[_-]?token\\s*[:=]\\s*[\'"]([A-Za-z0-9\\-_]{37,45})[\'"]', 3.5],
  ['CP-SEC-GLK-010', 'Cloudflare R2 Secret Key', 'r2[_-]?secret[_-]?access[_-]?key\\s*[:=]\\s*[\'"]([a-f0-9]{48,64})[\'"]', 3.4],
  ['CP-SEC-GLK-011', 'Clojars Deploy Token', '\\b(CLOJARS_[a-zA-Z0-9]{60})\\b', 3.5],
  ['CP-SEC-GLK-012', 'Cohere API Token', 'cohere[_-]?api[_-]?key\\s*[:=]\\s*[\'"]([A-Za-z0-9]{38,44})[\'"]', 3.4],
  ['CP-SEC-GLK-013', 'Databricks API Token', '\\b(dapi[a-h0-9]{32}(?:-[1-9])?)\\b', 3.3],
  ['CP-SEC-GLK-014', 'Datadog Access Token', 'dd[_-]?api[_-]?key\\s*[:=]\\s*[\'"]([a-f0-9]{32})[\'"]', 3.2],
  ['CP-SEC-GLK-015', 'DeepSeek API Key', 'deepseek[_-]?api[_-]?key\\s*[:=]\\s*[\'"](sk-[A-Za-z0-9]{24,})[\'"]', 3.4],
  ['CP-SEC-GLK-016', 'DigitalOcean PAT', '\\b(dop_v1_[a-f0-9]{64})\\b', 3.4],
  ['CP-SEC-GLK-017', 'DigitalOcean OAuth Token', '\\b(doo_v1_[a-f0-9]{64})\\b', 3.4],
  ['CP-SEC-GLK-018', 'DigitalOcean Refresh Token', '\\b(dor_v1_[a-f0-9]{64})\\b', 3.4],
  ['CP-SEC-GLK-019', 'Discord Bot Token', 'discord[_-]?bot[_-]?token\\s*[:=]\\s*[\'"]([A-Za-z0-9\\._\\-]{50,})[\'"]', 3.5],
  ['CP-SEC-GLK-020', 'Docker Hub PAT', '\\b(dckr_pat_[A-Za-z0-9\\-_]{24,})\\b', 3.4],
  ['CP-SEC-GLK-021', 'Dropbox Access Token', '\\b(sl\\.[A-Za-z0-9\\-_]{100,})\\b', 3.6],
  ['CP-SEC-GLK-022', 'Duffel API Token', '\\b(duffel_(?:test|live)_[A-Za-z0-9\\-_]{40,})\\b', 3.4],
  ['CP-SEC-GLK-023', 'Dynatrace API Token', '\\b(dt0c01\\.[A-Z0-9]{24}\\.[A-Z0-9]{64})\\b', 3.5],
  ['CP-SEC-GLK-024', 'EasyPost API Key', '\\b(EZ(?:AK|TK)[a-z0-9]{54})\\b', 3.4],
  ['CP-SEC-GLK-025', 'Fastly API Token', 'fastly[_-]?(?:api)?[_-]?token\\s*[:=]\\s*[\'"]([A-Za-z0-9\\-_]{32})[\'"]', 3.4],
  ['CP-SEC-GLK-026', 'Figma Personal Access Token', '\\b(figd_[A-Za-z0-9\\-_]{40,})\\b', 3.5],
  ['CP-SEC-GLK-027', 'Flutterwave Secret Key', '\\b(FLWSECK-[0-9a-f]{32}-X)\\b', 3.4],
  ['CP-SEC-GLK-028', 'Fly.io API Token', '\\b(fo1_[A-Za-z0-9\\-_]{40,})\\b', 3.5],
  ['CP-SEC-GLK-029', 'Frame.io API Token', '\\b(fio-u-[A-Za-z0-9\\-_=]{64})\\b', 3.5],
  ['CP-SEC-GLK-030', 'Grafana API Key', '\\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})\\b', 3.4],
  ['CP-SEC-GLK-031', 'Grafana Cloud Token', '\\b(glc_[A-Za-z0-9+/=]{32,})\\b', 3.4],
  ['CP-SEC-GLK-032', 'HashiCorp Vault Token', '\\b(hvs\\.[A-Za-z0-9\\-_]{24,})\\b', 3.4],
  ['CP-SEC-GLK-033', 'HashiCorp Terraform Cloud Token', '\\b([a-z0-9]{14}\\.atlasv1\\.[a-z0-9\\-_=]{60,70})\\b', 3.5],
  ['CP-SEC-GLK-034', 'Heroku API Key', 'heroku[_-]?api[_-]?key\\s*[:=]\\s*[\'"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[\'"]', 3.2],
  ['CP-SEC-GLK-035', 'HubSpot API Key', '\\b(pat-(?:na1|eu1)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\\b', 3.3],
  ['CP-SEC-GLK-036', 'LaunchDarkly Access Token', '\\b(api-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\\b', 3.3],
  ['CP-SEC-GLK-037', 'Linear API Key', '\\b(lin_api_[A-Za-z0-9]{40})\\b', 3.5],
  ['CP-SEC-GLK-038', 'Lob Live API Key', '\\b(live_[0-9a-f]{35})\\b', 3.3],
  ['CP-SEC-GLK-039', 'Mailgun Private API Key', '\\b(key-[0-9a-f]{32})\\b', 3.3],
  ['CP-SEC-GLK-040', 'Mapbox Access Token', '\\b(sk\\.eyJ[A-Za-z0-9\\-_]{40,}\\.[A-Za-z0-9\\-_]{20,})\\b', 3.6],
  ['CP-SEC-GLK-041', 'MessageBird API Key', 'messagebird[_-]?api[_-]?key\\s*[:=]\\s*[\'"]([A-Za-z0-9]{25})[\'"]', 3.3],
  ['CP-SEC-GLK-042', 'Mistral API Key', 'mistral[_-]?api[_-]?key\\s*[:=]\\s*[\'"]([A-Za-z0-9]{32})[\'"]', 3.4],
  ['CP-SEC-GLK-043', 'Netlify Access Token', '\\b(nfp_[A-Za-z0-9]{36,})\\b', 3.4],
  ['CP-SEC-GLK-044', 'New Relic User API Key', '\\b(NRAK-[A-Z0-9]{27})\\b', 3.4],
  ['CP-SEC-GLK-045', 'Notion Integration Secret', '\\b(ntn_[0-9]{11}[A-Za-z0-9]{30,}|secret_[A-Za-z0-9]{43})\\b', 3.5],
  ['CP-SEC-GLK-046', 'NPM Automation Token', '\\b(npm_[A-Za-z0-9]{36})\\b', 3.5],
  ['CP-SEC-GLK-047', 'Okta API Token', 'okta[_-]?api[_-]?token\\s*[:=]\\s*[\'"](00[A-Za-z0-9\\-_]{40})[\'"]', 3.5],
  ['CP-SEC-GLK-048', 'PlanetScale Password', '\\b(pscale_pw_[A-Za-z0-9\\-_]{32,})\\b', 3.5],
  ['CP-SEC-GLK-049', 'PlanetScale OAuth Token', '\\b(pscale_oauth_[A-Za-z0-9\\-_]{32,})\\b', 3.5],
  ['CP-SEC-GLK-050', 'Postman API Key', '\\b(PMAK-[0-9a-f]{24}-[0-9a-f]{34})\\b', 3.5],
  ['CP-SEC-GLK-051', 'PyPI API Token', '\\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\\-_]{50,})\\b', 3.6],
  ['CP-SEC-GLK-052', 'Resend API Key', '\\b(re_[A-Za-z0-9]{28,})\\b', 3.4],
  ['CP-SEC-GLK-053', 'RubyGems API Key', '\\b(rubygems_[0-9a-f]{48})\\b', 3.4],
  ['CP-SEC-GLK-054', 'Sentry Auth Token', '\\b(sntrys_[A-Za-z0-9+/=]{50,})\\b', 3.6],
  ['CP-SEC-GLK-055', 'Shopify Access Token', '\\b(shpat_[0-9a-f]{32})\\b', 3.4],
  ['CP-SEC-GLK-056', 'Twilio API Key', '\\b(SK[0-9a-f]{32})\\b', 3.3],
  ['CP-SEC-GLK-057', 'Vercel Access Token', '\\b(vcp_[A-Za-z0-9]{30,})\\b', 3.4],
  ['CP-SEC-GLK-058', 'Square Access Token', '\\b(sq0atp-[0-9A-Za-z\\-_]{22})\\b', 3.4],
  ['CP-SEC-GLK-059', 'Squarespace API Key', 'squarespace[_-]?api[_-]?key\\s*[:=]\\s*[\'"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[\'"]', 3.3],
  ['CP-SEC-GLK-060', 'SendGrid API Key', '\\b(SG\\.[A-Za-z0-9\\-_]{22}\\.[A-Za-z0-9\\-_]{43})\\b', 3.5]
].map(([id, provider, pattern, minEntropy]) => ({ id, provider, pattern, minEntropy }));

async function main() {
  const resDataDir = path.join(repoRoot, 'apps', 'desktop', 'resources', 'data');
  await fs.mkdir(dataDir, { recursive: true });
  await fs.mkdir(resDataDir, { recursive: true });
  const retireJson = JSON.stringify({ schemaVersion: '1.0', source: 'retirejs-curated-offline', generatedAt: new Date().toISOString(), libraries: RETIREJS_LIBRARIES }, null, 2) + '\n';
  const nucleiJson = JSON.stringify({ schemaVersion: '1.0', source: 'nuclei-passive-read-only', generatedAt: new Date().toISOString(), rules: NUCLEI_PASSIVE_RULES }, null, 2) + '\n';
  const secretsJson = JSON.stringify({ schemaVersion: '1.0', source: 'gitleaks-mit-calibrated-offline', generatedAt: new Date().toISOString(), rules: EXTRA_SECRET_RULES }, null, 2) + '\n';

  await fs.writeFile(path.join(dataDir, 'retirejs-repo.json'), retireJson, 'utf8');
  await fs.writeFile(path.join(resDataDir, 'retirejs-repo.json'), retireJson, 'utf8');
  await fs.writeFile(path.join(dataDir, 'nuclei-passive-rules.json'), nucleiJson, 'utf8');
  await fs.writeFile(path.join(resDataDir, 'nuclei-passive-rules.json'), nucleiJson, 'utf8');
  await fs.writeFile(path.join(dataDir, 'secrets-rules.json'), secretsJson, 'utf8');
  await fs.writeFile(path.join(resDataDir, 'secrets-rules.json'), secretsJson, 'utf8');

  const iacPath = path.join(dataDir, 'iac-rules.json');
  const iac = JSON.parse(await fs.readFile(iacPath, 'utf8'));
  const iacIds = new Set(iac.rules.map((r) => r.id));
  for (const r of EXTRA_IAC_RULES) {
    if (!iacIds.has(r.id)) {
      iac.rules.push(r);
      iacIds.add(r.id);
    }
  }
  iac.version = '3.4.2';
  const iacJson = JSON.stringify(iac, null, 2) + '\n';
  await fs.writeFile(iacPath, iacJson, 'utf8');
  await fs.writeFile(path.join(resDataDir, 'iac-rules.json'), iacJson, 'utf8');

  console.log(
    `Generated offline packs: ${RETIREJS_LIBRARIES.length} RetireJS libs, ${NUCLEI_PASSIVE_RULES.length} passive Nuclei rules, ${iac.rules.length} IaC rules, ${EXTRA_SECRET_RULES.length} extra Gitleaks secret rules.`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
