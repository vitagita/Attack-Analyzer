use super::{Confidence, Severity, SigMode, SignatureDef, StackProfile};

fn git_exclusions() -> Vec<String> {
    vec![
        "/src/".into(),
        "/raw/".into(),
        "/blob/".into(),
        "/blame/".into(),
    ]
}

#[allow(clippy::too_many_arguments)]
fn sig(
    id: &str,
    name: &str,
    category: &str,
    source: &str,
    cve_ids: &[&str],
    in_cisa_kev: bool,
    severity: Severity,
    weight: u16,
    mode: SigMode,
    stack_profiles: Vec<StackProfile>,
    exact_methods: &[&str],
    headers_present: &[&str],
    path_exact: &[&str],
    backup_ext: &[&str],
    path_prefix: &[&str],
    uri_anchors: &[&str],
    query_anchors: &[&str],
    header_anchors: &[&str],
    body_anchors: &[&str],
    path_exclusions: Vec<String>,
    status_code: u16,
) -> SignatureDef {
    SignatureDef {
        id: id.into(),
        name: name.into(),
        category: category.into(),
        source: source.into(),
        cve_ids: cve_ids.iter().map(|s| (*s).to_string()).collect(),
        in_cisa_kev,
        severity,
        confidence: Confidence::High,
        weight,
        mode,
        stack_profiles,
        methods: vec![],
        exact_methods: exact_methods.iter().map(|s| (*s).to_string()).collect(),
        headers_present: headers_present.iter().map(|s| (*s).to_string()).collect(),
        path_exact: path_exact.iter().map(|s| (*s).to_string()).collect(),
        backup_ext: backup_ext.iter().map(|s| (*s).to_string()).collect(),
        path_prefix: path_prefix.iter().map(|s| (*s).to_string()).collect(),
        uri_anchors: uri_anchors.iter().map(|s| (*s).to_string()).collect(),
        query_anchors: query_anchors.iter().map(|s| (*s).to_string()).collect(),
        header_anchors: header_anchors.iter().map(|s| (*s).to_string()).collect(),
        body_anchors: body_anchors.iter().map(|s| (*s).to_string()).collect(),
        regex_verify: None,
        require_also: None,
        path_exclusions,
        status_code,
        content_type: "text/plain; charset=utf-8".into(),
        decoy_body: if status_code == 200 {
            "OK\n".into()
        } else {
            "Forbidden\n".into()
        },
    }
}

/// Expanded built-in Threat & CVE Knowledge Base (2017–2026 CISA KEV, NVD, OWASP CRS 913–944,
/// Nuclei, ET Open, and real attack vectors from `knowledge-base.md` / `bot-net.ipset.txt`).
pub fn builtin_signatures() -> Vec<SignatureDef> {
    use Severity::*;
    use SigMode::*;
    use StackProfile::*;
    let git = git_exclusions();

    vec![
        // ================= 1. 2024–2026 CRITICAL WEB / RCE CVEs =================
        sig("SIG-KEV-2026-142748", "NemesIIS ASP.NET Cookieless Session RCE", "cve_nemesiis_rce", "cisa_kev", &["CVE-2026-142748"], true, Critical, 100, InstantBan, vec![AspnetIis, Generic], &[], &[], &[], &[], &[], &["/(x(a))/", "%e2%80%a8"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2026-109618", "PHP2Shell Remote Code Execution", "cve_php2shell_rce", "cisa_kev", &["CVE-2026-109618", "CVE-2026-109619"], true, Critical, 98, InstantBan, vec![PhpCms, Generic], &[], &[], &[], &[], &[], &["/php2shell", "call_user_func_array"], &["allow_url_include", "auto_prepend_file"], &[], &[], git.clone(), 403),
        sig("SIG-KEV-2026-87902", "WordPress Core Page-Template LFI/RCE", "cve_wordpress_core_rce", "cisa_kev", &["CVE-2026-87902"], true, Critical, 98, InstantBan, vec![PhpCms, Generic], &[], &[], &[], &[], &[], &[], &["_wp_page_template", "wp_template_part"], &[], &[], git.clone(), 403),
        sig("SIG-KEV-2025-55182", "React2Shell / Next.js RSC Server Action RCE", "cve_react2shell_rsc_trap", "cisa_kev", &["CVE-2025-55182", "CVE-2025-66478"], true, Critical, 100, InstantBan, vec![], &[], &["next-action"], &[], &[], &["/_next"], &[], &[], &[], &[], vec![], 200),
        sig("SIG-KEV-2025-29927", "Next.js Middleware Subrequest Auth Bypass", "cve_nextjs_middleware_bypass", "cisa_kev", &["CVE-2025-29927"], true, Critical, 100, InstantBan, vec![NodejsNextjs, Generic], &[], &["x-middleware-subrequest"], &[], &[], &[], &[], &[], &["middleware:middleware"], &[], vec![], 403),
        sig("SIG-KEV-2024-4577", "PHP-CGI Argument Injection / ThinkPHP RCE", "cve_php_cgi_rce_trap", "cisa_kev", &["CVE-2024-4577"], true, Critical, 100, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &["allow_url_include", "auto_prepend_file", "invokefunction", "%25ad"], &[], &[], vec![], 200),
        sig("SIG-KEV-2024-36401", "GeoServer OGC Filter Property Name RCE", "cve_geoserver_rce", "cisa_kev", &["CVE-2024-36401"], true, Critical, 98, InstantBan, vec![], &[], &[], &[], &[], &["/geoserver"], &["/geoserver/wfs", "/geoserver/wms"], &["exec(java.lang.runtime"], &[], &["exec(java.lang.runtime"], vec![], 403),
        sig("SIG-KEV-2024-38474", "Apache HTTP Server Substitution Encoding SSRF/RCE", "cve_apache_mod_rewrite", "cisa_kev", &["CVE-2024-38474", "CVE-2024-38475"], true, High, 90, InstantBan, vec![], &[], &[], &[], &[], &[], &["%3f.php", "%3f/etc/"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2024-27198", "JetBrains TeamCity Auth Bypass", "cve_teamcity_auth_bypass", "cisa_kev", &["CVE-2024-27198"], true, Critical, 96, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &["jsp=/app/rest/"], &[], &[], vec![], 403),
        sig("SIG-KEV-2024-23897", "Jenkins CLI Arbitrary File Read", "cve_jenkins_lfi", "cisa_kev", &["CVE-2024-23897"], true, Critical, 95, InstantBan, vec![], &[], &[], &[], &[], &["/cli"], &["/cli?remoting=false"], &["@/etc/passwd", "@/proc/"], &[], &[], vec![], 403),
        sig("SIG-KEV-2024-47575", "Fortinet FortiManager fgfmsd Missing Auth", "cve_fortimanager_rce", "cisa_kev", &["CVE-2024-47575"], true, Critical, 95, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/fgfmsd"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2024-12847", "Netgear setup.cgi OS Command Injection", "cve_netgear_rce", "cisa_kev", &["CVE-2024-12847"], true, Critical, 95, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &["todo=syscmd", "netgear.cfg"], &[], &[], vec![], 403),
        sig("SIG-KEV-2024-3721", "TBK DVR Unauthenticated Command Injection", "cve_tbk_dvr_rce", "cisa_kev", &["CVE-2024-3721"], true, Critical, 100, InstantBan, vec![], &[], &[], &[], &[], &[], &["/device.rsp"], &["___s_o_s_t_r_e_a_max___"], &[], &[], vec![], 403),
        sig("SIG-KEV-2024-24919", "Check Point Security Gateway File Read", "cve_checkpoint_lfi", "cisa_kev", &["CVE-2024-24919"], true, Critical, 98, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/clients/mycrl"], &[], &[], &["aCSHELL/../../../../"], vec![], 403),
        sig("SIG-KEV-2024-0012", "PAN-OS Management Web Auth Bypass", "cve_panos_auth_bypass", "cisa_kev", &["CVE-2024-0012", "CVE-2024-9474"], true, Critical, 98, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/unauth/%252e%252e/", "/php/utils/createRemoteAppwebSession"], &[], &[], &[], vec![], 403),

        // ================= 2. 2017–2023 CRITICAL RCE / TRAVERSAL / AUTH BYPASS =================
        sig("SIG-KEV-2023-34409", "Percona PMM Path Traversal / Auth Bypass", "cve_percona_pmm_traversal", "cisa_kev", &["CVE-2023-34409"], true, Critical, 100, InstantBan, vec![], &[], &[], &[], &[], &[], &["/graph/%2e%2e/v1/management/", "/graph/../v1/management/"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2023-22515", "Atlassian Confluence Broken Access Control", "cve_confluence_auth", "cisa_kev", &["CVE-2023-22515", "CVE-2023-22518"], true, Critical, 98, InstantBan, vec![], &[], &[], &[], &[], &[], &["/setup/setupadministrator.action", "/server-info.action"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2022-26134", "Atlassian Confluence OGNL Injection RCE", "cve_confluence_ognl", "cisa_kev", &["CVE-2022-26134"], true, Critical, 100, InstantBan, vec![], &[], &[], &[], &[], &[], &["/%24%7b(", "${(#a="], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2023-4966", "Citrix Bleed NetScaler Session Leak", "cve_citrix_bleed", "cisa_kev", &["CVE-2023-4966"], true, Critical, 98, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/oauth/idp/.well-known/openid-configuration"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2023-27350", "PaperCut NG/MF Setup Auth Bypass RCE", "cve_papercut_rce", "cisa_kev", &["CVE-2023-27350"], true, Critical, 95, InstantBan, vec![], &[], &[], &[], &[], &[], &["/app?service=page/setupcompleted"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2023-35078", "Ivanti EPMM Auth Bypass", "cve_ivanti_epmm", "cisa_kev", &["CVE-2023-35078"], true, Critical, 96, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/mifs/aad/api/v2/authorized/users"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2023-46805", "Ivanti Connect Secure Auth Bypass / Cmd Inj", "cve_ivanti_ics", "cisa_kev", &["CVE-2023-46805", "CVE-2024-21887", "CVE-2025-0282"], true, Critical, 98, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &["/dana-na"], &["/api/v1/totp/user-backup-code/", "/api/v1/system/maintenance/archiving/"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2023-34362", "MOVEit Transfer SQLi / RCE", "cve_moveit_sqli", "cisa_kev", &["CVE-2023-34362"], true, Critical, 98, InstantBan, vec![], &[], &[], &[], &[], &[], &["/moveitisapi/moveitisapi.dll", "/machine2.aspx"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2022-22965", "Spring4Shell ClassLoader RCE", "cve_spring4shell", "cisa_kev", &["CVE-2022-22965"], true, Critical, 98, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &["class.module.classloader"], &[], &["class.module.classloader"], vec![], 403),
        sig("SIG-KEV-2022-22963", "Spring Cloud Function SpEL Injection", "cve_spring_spel", "cisa_kev", &["CVE-2022-22963"], true, Critical, 98, InstantBan, vec![], &[], &["spring.cloud.function.routing-expression"], &[], &[], &["/functionrouter"], &[], &[], &["t(java.lang.runtime)"], &[], vec![], 403),
        sig("SIG-KEV-2022-1388", "F5 BIG-IP iControl REST Auth Bypass", "cve_f5_bigip", "cisa_kev", &["CVE-2022-1388"], true, Critical, 98, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &["/mgmt/tm/util/bash"], &["/mgmt/shared/authn/login"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2022-40684", "FortiOS Admin Auth Bypass", "cve_fortios_bypass", "cisa_kev", &["CVE-2022-40684"], true, Critical, 96, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/api/v2/cmdb/system/admin"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2022-41082", "MS Exchange ProxyNotShell / ProxyShell", "cve_exchange_proxyshell", "cisa_kev", &["CVE-2022-41082", "CVE-2021-34473"], true, Critical, 96, InstantBan, vec![], &[], &[], &[], &[], &["/autodiscover", "/owa"], &["/autodiscover/autodiscover.json", "/powershell?serializationlevel="], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2022-24706", "Apache CouchDB / Erlang Dist Recon", "cve_couchdb_recon", "nuclei", &["CVE-2022-24706"], false, High, 75, InstantBan, vec![], &[], &[], &[], &[], &[], &["/_users/_all_docs", "/_node/_local/_config"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2021-44228", "Log4Shell JNDI Injection (URI/Headers/Body)", "cve_log4shell_jndi_trap", "cisa_kev", &["CVE-2021-44228", "CVE-2021-45046"], true, Critical, 100, InstantBan, vec![], &[], &[], &[], &[], &[], &["${jndi:", "%24%7bjndi", "${lower:j", "${env:"], &["${jndi:", "%24%7bjndi", "${lower:j"], &["${jndi:", "%24%7bjndi", "${lower:j"], &["${jndi:"], vec![], 200),
        sig("SIG-KEV-2021-41773", "Apache HTTP Server 2.4.49/50 Path Traversal", "cve_apache_traversal", "cisa_kev", &["CVE-2021-41773", "CVE-2021-42013"], true, Critical, 98, InstantBan, vec![], &[], &[], &[], &[], &[], &["/cgi-bin/.%2e/", "/cgi-bin/%%32%65", "/icons/.%2e/"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2021-3129", "Laravel Ignition Debug Mode RCE", "cve_laravel_ignition_trap", "cisa_kev", &["CVE-2021-3129"], true, Critical, 98, InstantBan, vec![PhpCms, Generic], &[], &[], &[], &[], &["/_ignition"], &["/_ignition/execute-solution"], &[], &[], &[], vec![], 200),
        sig("SIG-KEV-2021-26084", "Confluence OGNL Template Injection", "cve_confluence_2021", "cisa_kev", &["CVE-2021-26084"], true, Critical, 95, InstantBan, vec![], &[], &[], &[], &[], &[], &["/pages/createpage-entervariables.action"], &["querystring="], &[], &[], vec![], 403),
        sig("SIG-CVE-2021-24931", "WordPress SCCP Results Export SQLi", "cve_wp_sccp_sqli", "nuclei", &["CVE-2021-24931"], false, Critical, 90, InstantBan, vec![PhpCms, Generic], &[], &[], &[], &[], &[], &[], &["ays_sccp_results_export_file"], &[], &[], vec![], 403),
        sig("SIG-KEV-2020-5902", "F5 BIG-IP TMUI RCE", "cve_f5_tmui", "cisa_kev", &["CVE-2020-5902"], true, Critical, 96, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/tmui/login.jsp/..;/"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2020-14882", "Oracle WebLogic Console Auth Bypass RCE", "cve_weblogic_rce", "cisa_kev", &["CVE-2020-14882", "CVE-2020-14883"], true, Critical, 96, InstantBan, vec![], &[], &[], &[], &[], &[], &["/console/images/%252e%252e%252fconsole.portal", "/wls-wsat/"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2019-19781", "Citrix ADC/Gateway Directory Traversal RCE", "cve_citrix_19781", "cisa_kev", &["CVE-2019-19781"], true, Critical, 98, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &["/vpns"], &["/vpn/../vpns/portal/scripts/"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2019-11510", "Pulse Connect Secure Arbitrary File Read", "cve_pulse_lfi", "cisa_kev", &["CVE-2019-11510"], true, Critical, 96, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/dana-na/../dana/html5acc/"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2018-13379", "Fortinet FortiOS SSL-VPN File Read", "cve_fortios_lfi", "cisa_kev", &["CVE-2018-13379"], true, Critical, 96, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &[], &["/remote/fgt_lang?lang=/../../../"], &[], &[], &[], vec![], 403),
        sig("SIG-KEV-2017-9841", "PHPUnit eval-stdin.php RCE", "cve_phpunit_rce_trap", "cisa_kev", &["CVE-2017-9841"], true, Critical, 100, InstantBan, vec![], &[], &[], &["/vendor/phpunit/phpunit/src/util/php/eval-stdin.php"], &[], &["/vendor/phpunit"], &["eval-stdin.php"], &[], &[], &[], vec![], 200),
        sig("SIG-KEV-2017-5638", "Apache Struts2 Content-Type OGNL RCE", "cve_struts2_rce", "cisa_kev", &["CVE-2017-5638"], true, Critical, 98, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &[], &["#cmd=", "#memberaccess", "ognl.ognlcontext"], &[], vec![], 403),
        sig("SIG-KEV-2014-6271", "Shellshock CGI Bash RCE", "cve_shellshock", "cisa_kev", &["CVE-2014-6271"], true, Critical, 98, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &[], &["() { :; };", "() { :;};"], &[], vec![], 403),

        // ================= 3. IoT / BOTNET / VPN EDGE =================
        sig("SIG-IOT-JAWS-01", "JAWS / Mozi IoT Loader Command Injection", "iot_jaws_mozi_rce", "et_open", &["EDB-41471"], false, Critical, 95, InstantBan, vec![], &[], &[], &[], &[], &[], &["/shell", "mozi.a", "mozi.m"], &["/jaws", "wget+", "chmod%20777", "rm+-rf+"], &[], &[], vec![], 403),
        sig("SIG-IOT-BOA-01", "Boa IoT / Router Login & Command Injection", "iot_boa_probe", "et_open", &["CVE-2021-35394"], false, High, 85, InstantBan, vec![], &[], &[], &[], &[], &["/boaform"], &["/boaform/admin/formlogin", "/cgi-bin/admin/cmd"], &["adminisp", "uname+-a"], &[], &[], vec![], 403),
        sig("SIG-IOT-GPON-01", "GPON Router Command Injection", "iot_gpon_rce", "et_open", &["CVE-2018-10561", "CVE-2018-10562"], false, Critical, 90, InstantBan, vec![], &[], &[], &[], &[], &[], &["/gponform/diag_form"], &[], &[], &[], vec![], 403),
        sig("SIG-IOT-HNAP-01", "D-Link HNAP1 SOAP Action RCE", "iot_dlink_hnap", "et_open", &["CVE-2015-2051"], false, High, 85, InstantBan, vec![], &[], &[], &[], &[], &["/hnap1"], &["/hnap1/"], &[], &["soapaction"], &[], vec![], 403),
        sig("SIG-VPN-CISCO-ASA", "Cisco ASA / FTD WebVPN Exploit Probe", "cve_cisco_asa_trap", "cisa_kev", &["CVE-2026-131524", "CVE-2024-20353", "CVE-2020-3452"], true, Critical, 96, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &["/+cscoe+", "/+cscou+"], &["/+cscoe+/translation-table"], &[], &[], &[], vec![], 403),
        sig("SIG-VPN-FORTI-21762", "Fortinet SSL-VPN Out-of-Bounds Write", "cve_fortinet_vpn_trap", "cisa_kev", &["CVE-2024-21762", "CVE-2023-27997"], true, Critical, 96, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &["/remote/login", "/remote/hostcheck_validate"], &[], &[], &[], &[], vec![], 403),
        sig("SIG-VPN-PALO-3400", "PAN-OS GlobalProtect Command Injection", "cve_paloalto_vpn_trap", "cisa_kev", &["CVE-2024-3400"], true, Critical, 98, InstantBan, vec![VpnEdge, Generic], &[], &[], &[], &[], &["/ssl-vpn", "/global-protect"], &["/ssl-vpn/hipreport.esp"], &[], &[], &[], vec![], 403),
        sig("SIG-VPN-3XUI", "VPN Panel Scanners (3x-ui / Marzban / X-UI)", "vpn_panel_trap", "builtin", &["PANEL-RECON"], false, Critical, 90, InstantBan, vec![], &[], &[], &[], &[], &["/panel/api/inbounds", "/api/admin/token", "/xui"], &[], &[], &[], &[], vec![], 200),

        // ================= 4. OWASP CRS 913–944 & EXPOSURES =================
        sig("SIG-CRS-942100", "OWASP CRS SQL Injection (EXTRACTVALUE / UNION / SLEEP)", "owasp_sqli", "owasp_crs", &["CWE-89"], false, Critical, 92, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &["extractvalue", "union+select", "union%20select", "union select", "updatexml(", "sleep(", "benchmark(", "waitfor%20delay", "information_schema"], &[], &["extractvalue(", "union select", "waitfor delay"], vec![], 403),
        sig("SIG-CRS-930100", "OWASP CRS Path Traversal / LFI (/etc/passwd, %2e%2e)", "cve_path_traversal_trap", "owasp_crs", &["CWE-22"], true, Critical, 95, InstantBan, vec![], &[], &[], &[], &[], &[], &["/../", "..%2f", "%2e%2e", "/etc/passwd", "/etc/shadow", "php://", "win.ini", "/proc/self/environ"], &["/etc/passwd", "php://", "%2e%2e", "win.ini"], &[], &[], vec![], 403),
        sig("SIG-CRS-932100", "OWASP CRS OS Command Injection", "owasp_cmdi", "owasp_crs", &["CWE-78"], false, Critical, 92, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &[";wget%20", ";curl%20", "|wget+", ";cat%20/etc/", "/bin/sh", "busybox%20"], &[], &[], vec![], 403),
        sig("SIG-CRS-933100", "OWASP CRS PHP Code Injection / Webshell", "owasp_php_inject", "owasp_crs", &["CWE-94"], false, Critical, 90, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &["base64_decode(", "shell_exec(", "passthru(", "system("], &[], &["<?php"], git.clone(), 403),
        sig("SIG-CRS-941100", "OWASP CRS XSS Probe", "owasp_xss", "owasp_crs", &["CWE-79"], false, High, 75, Strike, vec![], &[], &[], &[], &[], &[], &["<script>", "%3cscript%3e"], &["<script>", "%3cscript%3e", "javascript:", "onerror="], &[], &[], vec![], 403),
        sig("SIG-CRS-944100", "OWASP CRS Java / SSTI / XXE Probe", "owasp_ssti_xxe", "owasp_crs", &["CWE-611", "CWE-917"], false, Critical, 90, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &["{{7*7}}", "${7*7}", "<!entity"], &[], &["<!entity", "system \"file://"], vec![], 403),
        sig("SIG-CRS-913100", "OWASP CRS Bad Scanner User-Agents", "bad_scanner_ua", "owasp_crs", &["SCAN-UA"], false, High, 70, Strike, vec![], &[], &[], &[], &[], &[], &[], &[], &["sqlmap", "nikto", "nuclei", "nmap", "masscan", "zgrab", "acunetix", "dirbuster", "gobuster", "ffuf"], &[], vec![], 403),
        sig("SIG-CRS-931100", "Cloud Metadata SSRF (AWS/GCP/Azure IMDS)", "ssrf_imds", "owasp_crs", &["CWE-918"], false, Critical, 95, InstantBan, vec![], &[], &[], &[], &[], &[], &[], &["169.254.169.254", "metadata.google.internal"], &[], &[], vec![], 403),
        sig("SIG-HTTP-BAK-01", "PHP / Config / SQL Backup Source Leak", "backup_source_leak", "owasp_crs", &["CWE-530"], false, High, 75, InstantBan, vec![], &[], &[], &[], &[".php.bak", ".php.inc", ".php~", ".php.old", ".php.swp", ".sql.gz", ".bak"], &[], &[], &[], &[], &[], git.clone(), 404),
        sig("SIG-HTTP-CONNECT", "HTTP CONNECT Open-Proxy Probe", "open_proxy_connect", "builtin", &["CWE-441"], false, High, 65, InstantBan, vec![], &["CONNECT"], &[], &[], &[], &[], &[], &[], &[], &[], vec![], 405),

        // ================= 5. SECRETS, DEVOPS, CMS & ENTERPRISE =================
        sig("SIG-ENV-001", "Environment / VCS / Cloud Secret Exposure", "env_secret_leak_trap", "builtin", &["CWE-538"], false, Critical, 92, InstantBan, vec![], &[], &[], &["/.env", "/.env.local", "/.env.prod", "/.git/config", "/credentials.json", "/secrets.json", "/terraform.tfstate", "/id_rsa", "/id_ed25519", "/server.key"], &[], &["/.env", "/.git", "/.aws", "/.ssh", "/.svn", "/.hg", "/.vscode", "/.config/gcloud"], &[], &[], &[], &[], vec![], 200),
        sig("SIG-DEVOPS-ACT", "Spring Actuator / Docker / K8s / DB Leaks", "devops_leak_trap", "builtin", &["CWE-200"], false, High, 82, InstantBan, vec![], &[], &[], &["/backup.sql", "/dump.sql", "/database.sql", "/backup.zip", "/backup.tar.gz", "/docker-compose.yml", "/.npmrc", "/.gitlab-ci.yml", "/.bash_history", "/server-status"], &[], &["/actuator", "/phpmyadmin", "/solr", "/manager/html", "/storage/logs"], &[], &[], &[], &[], vec![], 200),
        sig("SIG-CMS-DRUPAL", "Drupalgeddon2 / 3 Form RCE", "cve_drupalgeddon", "cisa_kev", &["CVE-2018-7600", "CVE-2019-6340"], true, Critical, 95, InstantBan, vec![PhpCms, Generic], &[], &[], &[], &[], &[], &[], &["element_parents=", "#post_render"], &[], &[], vec![], 403),
        sig("SIG-CMS-WP-SCAN", "WordPress Core / Login / XML-RPC Probes", "cms_wordpress_trap", "builtin", &["WP-RECON"], false, Medium, 45, Strike, vec![NodejsNextjs, AspnetIis, VpnEdge, Generic], &[], &[], &["/wp-login.php", "/xmlrpc.php"], &[], &["/wp-admin", "/wp-content", "/wp-includes"], &[], &[], &[], &[], git, 200),
        sig("SIG-API-GRAPHQL", "GraphQL Introspection / Batch Abuse Probe", "graphql_recon", "nuclei", &["API-RECON"], false, Medium, 40, Audit, vec![], &[], &[], &[], &[], &["/graphql"], &[], &[], &[], &["__schema"], vec![], 200),
        sig("SIG-DOCKER-API", "Exposed Docker Remote API Recon", "docker_api_recon", "et_open", &["CWE-306"], false, Critical, 92, InstantBan, vec![], &[], &[], &["/containers/json", "/images/json"], &[], &[], &[], &[], &[], &[], vec![], 403),
        sig("SIG-K8S-API", "Kubernetes / etcd Unauth API Probe", "k8s_api_recon", "et_open", &["CWE-306"], false, Critical, 92, InstantBan, vec![], &[], &[], &["/api/v1/namespaces/default/secrets", "/v2/keys"], &[], &[], &[], &[], &[], &[], vec![], 403),
        sig("SIG-GRAFANA-LFI", "Grafana Directory Traversal Plugin LFI", "cve_grafana_lfi", "cisa_kev", &["CVE-2021-43798"], true, Critical, 98, InstantBan, vec![], &[], &[], &[], &[], &[], &["/public/plugins/", "/../../../../etc/"], &[], &[], &[], vec![], 403),
        sig("SIG-ZABBIX-AUTH", "Zabbix SAML SSO Auth Bypass", "cve_zabbix_saml", "cisa_kev", &["CVE-2022-23131"], true, Critical, 95, InstantBan, vec![], &[], &[], &[], &[], &[], &["/index_sso.php"], &[], &[], &[], vec![], 403),
        sig("SIG-VMWARE-VC", "VMware vCenter Upload / RCE Probe", "cve_vmware_vcenter", "cisa_kev", &["CVE-2021-21972", "CVE-2023-34048"], true, Critical, 96, InstantBan, vec![], &[], &[], &[], &[], &[], &["/ui/vropspluginui/rest/services/"], &[], &[], &[], vec![], 403),
    ]
}
