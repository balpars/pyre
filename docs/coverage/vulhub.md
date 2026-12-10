# Coverage check: Vulhub CVEs against what PYRE can build, send and prove

Source: `vulhub@9b90d4276f84`, made 2026-12-05 by `pyre coverage`. Classified from public data only (each environment's compose/Dockerfile and the NVD CWE + description); a heuristic for planning, every row can be wrong.

PYRE has: build: multi_service, single_service; transport: http; proof: command_exec, crash, data_read, file_read, file_write.

**249 CVEs classified** (2 skipped).

| Status | CVEs | Meaning |
| --- | --- | --- |
| ready | 203 (82%) | every axis is built: needs only its catalog entry (verifier request, canary) |
| blocked | 33 (13%) | needs at least one new piece |
| unclassified | 13 (5%) | no CWE or wording PYRE maps to an effect |

## What to build next

Ranked by how many CVEs the piece **alone** would make ready (other pieces built already); "involved" counts every CVE that needs it.

| Piece | Alone | Involved | What it takes | Examples |
| --- | --- | --- | --- | --- |
| `transport:other_protocol` | 20 | 20 | send the attack over a non-HTTP protocol (raw TCP, RMI, T3, AJP, Redis, ...): a verifier request type for bytes over TCP | CVE-2012-2122, CVE-2017-10271, CVE-2017-17405, CVE-2017-7494 |
| `proof:victim_browser` | 5 | 5 | XSS, CSRF, open redirect run in a victim's browser, not on the server: a headless victim bot (a third role beside target and researcher box) logs in with a canary session and visits the page; the canary leaving the bot (XSS) or a planted record changing under the bot's session (CSRF) is the proof. The Threat axis already applies to these PoCs | CVE-2016-5385, CVE-2017-12794, CVE-2018-14574, CVE-2019-6341 |
| `proof:callback` | 4 | 4 | the target fetches an address PYRE names (SSRF): judge a target connection to a PYRE-owned sinkhole address as the proof | CVE-2021-21311, CVE-2021-40438, CVE-2021-40822, CVE-2024-28752 |
| `transport:attacker_server` | 3 | 3 | the attack makes the target fetch its payload from a server the attacker runs (a JNDI/LDAP referral server): PYRE must run that server in the lab | CVE-2021-42392, CVE-2021-44228, CVE-2023-25194 |
| `build:needs_skipped_files` | 2 | 2 | the environment's Dockerfile copies, or its compose mounts, files PYRE does not download (jars, scripts, archives); needs a reviewed way to fetch build inputs | CVE-2017-5223, CVE-2020-29599 |
| `build:refused` | 1 | 1 | the environment asks for privileges the lab refuses (privileged, host mounts, capabilities); usually out of scope | CVE-2025-1974 |

## Per axis

- **build**: single_service 180 (built), multi_service 66 (built), needs_skipped_files 2, refused 1
- **transport**: http 226 (built), other_protocol 20, attacker_server 3
- **proof**: command_exec 143 (built), data_read 52 (built), file_read 28 (built), unknown 13, victim_browser 5, callback 4, crash 2 (built), file_write 2 (built)

## Every CVE

| CVE | Environment | Status | Build | Transport | Proof | Why (transport) | Why (proof) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CVE-2010-2861 | `coldfusion/CVE-2010-2861` | ready | single_service | http | file_read | ports 8500 | description: "directory traversal" |
| CVE-2010-3863 | `shiro/CVE-2010-3863` | ready | single_service | http | file_read | ports 8080 | CWE-22 |
| CVE-2012-1823 | `php/CVE-2012-1823` | ready | single_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2012-2122 | `mysql/CVE-2012-2122` | blocked | single_service | other_protocol | data_read | only non-HTTP ports: 3306 | description: "bypass authentication" |
| CVE-2013-4547 | `nginx/CVE-2013-4547` | unclassified | multi_service | http | unknown | ports 80 | no known CWE (CWE-116) or wording |
| CVE-2014-0160 | `openssl/CVE-2014-0160` | ready | single_service | http | data_read | ports 80, 443 | description: "sensitive information" |
| CVE-2014-3120 | `elasticsearch/CVE-2014-3120` | ready | single_service | http | command_exec | ports 9200, 9300 | description: "execute arbitrary" |
| CVE-2014-3704 | `drupal/CVE-2014-3704` | ready | multi_service | http | data_read | ports 80 | description: "SQL injection" |
| CVE-2014-6271 | `bash/CVE-2014-6271` | ready | single_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2015-1427 | `elasticsearch/CVE-2015-1427` | ready | single_service | http | command_exec | ports 9200, 9300 | description: "execute arbitrary" |
| CVE-2015-3337 | `elasticsearch/CVE-2015-3337` | ready | single_service | http | file_read | ports 9200, 9300 | description: "Directory traversal" |
| CVE-2015-5254 | `activemq/CVE-2015-5254` | ready | single_service | http | command_exec | ports 61616, 8161 | description: "execute arbitrary" |
| CVE-2015-5531 | `elasticsearch/CVE-2015-5531` | ready | single_service | http | file_read | ports 9200, 9300 | description: "Directory traversal" |
| CVE-2015-8562 | `joomla/CVE-2015-8562` | ready | multi_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2016-10134 | `zabbix/CVE-2016-10134` | ready | multi_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2016-1897 | `ffmpeg/CVE-2016-1897` | ready | single_service | http | file_read | ports 8080 | description: "read arbitrary files" |
| CVE-2016-3088 | `activemq/CVE-2016-3088` | ready | single_service | http | command_exec | ports 61616, 8161 | description: "execute arbitrary" |
| CVE-2016-3714 | `imagemagick/CVE-2016-3714` | ready | single_service | http | command_exec | ports 8080 | description: "execute arbitrary" |
| CVE-2016-4437 | `shiro/CVE-2016-4437` | ready | single_service | http | command_exec | ports 8080 | description: "execute arbitrary" |
| CVE-2016-4977 | `spring/CVE-2016-4977` | ready | single_service | http | command_exec | ports 8080 | description: "remote code execution" |
| CVE-2016-5385 | `cgi/CVE-2016-5385` | blocked | multi_service | http | victim_browser | ports 80 | CWE-601 |
| CVE-2016-5734 | `phpmyadmin/CVE-2016-5734` | ready | multi_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2016-9086 | `gitlab/CVE-2016-9086` | ready | multi_service | http | data_read | ports 80, 22 | CWE-200 |
| CVE-2017-1000028 | `glassfish/CVE-2017-1000028` | ready | single_service | http | file_read | ports 4848, 5005 | description: "Directory Traversal" |
| CVE-2017-1000353 | `jenkins/CVE-2017-1000353` | ready | single_service | http | command_exec | ports 50000, 8080 | description: "remote code execution" |
| CVE-2017-10271 | `weblogic/CVE-2017-10271` | blocked | single_service | other_protocol | command_exec | description: "T3" | description: "takeover of" |
| CVE-2017-11610 | `supervisor/CVE-2017-11610` | ready | single_service | http | command_exec | ports 9001 | description: "execute arbitrary" |
| CVE-2017-12149 | `jboss/CVE-2017-12149` | ready | single_service | http | command_exec | ports 9990, 8080 | description: "execute arbitrary" |
| CVE-2017-12615 | `tomcat/CVE-2017-12615` | ready | single_service | http | command_exec | ports 8080 | CWE-434 |
| CVE-2017-12629 | `solr/CVE-2017-12629-RCE` | ready | single_service | http | command_exec | ports 8983, 5005 | description: "Remote code execution" |
| CVE-2017-12635 | `couchdb/CVE-2017-12635` | ready | multi_service | http | command_exec | ports 5984 | description: "Remote Code Execution" |
| CVE-2017-12636 | `couchdb/CVE-2017-12636` | ready | single_service | http | command_exec | ports 5984 | description: "execute arbitrary" |
| CVE-2017-12794 | `django/CVE-2017-12794` | blocked | multi_service | http | victim_browser | ports 8000 | description: "cross-site scripting" |
| CVE-2017-14849 | `node/CVE-2017-14849` | ready | single_service | http | file_read | ports 3000 | CWE-22 |
| CVE-2017-15715 | `httpd/CVE-2017-15715` | unclassified | single_service | http | unknown | ports 80 | no known CWE (CWE-20) or wording |
| CVE-2017-16082 | `node/CVE-2017-16082` | ready | multi_service | http | command_exec | ports 3000 | description: "remote code execution" |
| CVE-2017-17405 | `ruby/CVE-2017-17405` | blocked | single_service | other_protocol | command_exec | description: "FTP" | description: "command injection" |
| CVE-2017-17562 | `goahead/CVE-2017-17562` | ready | single_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2017-2824 | `zabbix/CVE-2017-2824` | ready | multi_service | http | command_exec | ports 10051 | description: "code execution" |
| CVE-2017-3066 | `coldfusion/CVE-2017-3066` | ready | single_service | http | command_exec | ports 8500 | description: "arbitrary code" |
| CVE-2017-4971 | `spring/CVE-2017-4971` | ready | single_service | http | data_read | ports 8080 | CWE-1188 |
| CVE-2017-5223 | `phpmailer/CVE-2017-5223` | blocked | needs_skipped_files | http | file_read | ports 80 | description: "local file" |
| CVE-2017-5645 | `log4j/CVE-2017-5645` | ready | single_service | http | command_exec | ports 4712 | description: "execute arbitrary" |
| CVE-2017-6920 | `drupal/CVE-2017-6920` | ready | single_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2017-7494 | `samba/CVE-2017-7494` | blocked | single_service | other_protocol | command_exec | description: "Samba" | description: "remote code execution" |
| CVE-2017-7504 | `jboss/CVE-2017-7504` | ready | single_service | http | command_exec | ports 8080 | description: "execute arbitrary" |
| CVE-2017-7525 | `jackson/CVE-2017-7525` | ready | single_service | http | command_exec | ports 8080 | description: "code execution" |
| CVE-2017-7529 | `nginx/CVE-2017-7529` | ready | single_service | http | data_read | ports 8080 | description: "sensitive information" |
| CVE-2017-8046 | `spring/CVE-2017-8046` | ready | single_service | http | command_exec | ports 8080 | description: "run arbitrary Java code" |
| CVE-2017-8291 | `python/PIL-CVE-2017-8291` | ready | single_service | http | command_exec | ports 8000 | description: "command execution" |
| CVE-2017-8386 | `git/CVE-2017-8386` | blocked | single_service | other_protocol | data_read | only non-HTTP ports: 22 | description: "gain privileges" |
| CVE-2017-8917 | `joomla/CVE-2017-8917` | ready | multi_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2017-9841 | `phpunit/CVE-2017-9841` | ready | single_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2017-9993 | `ffmpeg/CVE-2017-9993` | ready | single_service | http | file_read | ports 8080 | description: "read arbitrary files" |
| CVE-2018-1000006 | `electron/CVE-2018-1000006` | ready | multi_service | http | command_exec | ports 80 | description: "arbitrary command" |
| CVE-2018-1000533 | `gitlist/CVE-2018-1000533` | unclassified | single_service | http | unknown | ports 80 | no known CWE (CWE-20) or wording |
| CVE-2018-1000861 | `jenkins/CVE-2018-1000861` | ready | single_service | http | command_exec | ports 50000, 8080 | description: "code execution" |
| CVE-2018-10054 | `h2database/CVE-2018-10054` | ready | single_service | http | command_exec | ports 8080, 5005 | description: "remote code execution" |
| CVE-2018-1058 | `postgres/CVE-2018-1058` | blocked | single_service | other_protocol | command_exec | only non-HTTP ports: 5432 | description: "execute code" |
| CVE-2018-10933 | `libssh/CVE-2018-10933` | blocked | single_service | other_protocol | data_read | only non-HTTP ports: 22 | description: "unauthorized access" |
| CVE-2018-12613 | `phpmyadmin/CVE-2018-12613` | ready | multi_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2018-1270 | `spring/CVE-2018-1270` | ready | single_service | http | command_exec | ports 8080 | description: "remote code execution" |
| CVE-2018-1273 | `spring/CVE-2018-1273` | ready | single_service | http | command_exec | ports 8080 | description: "remote code execution" |
| CVE-2018-1297 | `jmeter/CVE-2018-1297` | blocked | single_service | other_protocol | data_read | only non-HTTP ports: 1099 | description: "unauthorized" |
| CVE-2018-14574 | `django/CVE-2018-14574` | blocked | single_service | http | victim_browser | ports 8000 | description: "Open Redirect" |
| CVE-2018-15473 | `openssh/CVE-2018-15473` | unclassified | single_service | other_protocol | unknown | only non-HTTP ports: 22 | no known CWE (CWE-362) or wording |
| CVE-2018-15685 | `electron/CVE-2018-15685` | ready | multi_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2018-16509 | `ghostscript/CVE-2018-16509` | ready | single_service | http | command_exec | ports 8080 | description: "execute code" |
| CVE-2018-17246 | `kibana/CVE-2018-17246` | ready | multi_service | http | command_exec | ports 5601 | description: "execute javascript code" |
| CVE-2018-18778 | `mini_httpd/CVE-2018-18778` | ready | single_service | http | file_read | ports 8080 | description: "read arbitrary files" |
| CVE-2018-18925 | `gogs/CVE-2018-18925` | ready | single_service | http | command_exec | ports 22, 3000 | description: "remote code execution" |
| CVE-2018-19475 | `ghostscript/CVE-2018-19475` | unclassified | single_service | http | unknown | ports 8080 | no known CWE (none) or wording |
| CVE-2018-19518 | `php/CVE-2018-19518` | ready | single_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2018-2628 | `weblogic/CVE-2018-2628` | blocked | single_service | other_protocol | command_exec | description: "T3" | description: "takeover of" |
| CVE-2018-2894 | `weblogic/CVE-2018-2894` | ready | single_service | http | command_exec | ports 7001 | description: "takeover of" |
| CVE-2018-3760 | `rails/CVE-2018-3760` | ready | single_service | http | file_read | ports 3000 | CWE-22 |
| CVE-2018-7490 | `uwsgi/CVE-2018-7490` | ready | single_service | http | file_read | ports 8080 | description: "directory traversal" |
| CVE-2018-7600 | `drupal/CVE-2018-7600` | ready | single_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2018-7602 | `drupal/CVE-2018-7602` | ready | single_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2018-8715 | `appweb/CVE-2018-8715` | ready | single_service | http | data_read | ports 8080 | description: "bypass authentication" |
| CVE-2019-0193 | `solr/CVE-2019-0193` | ready | single_service | http | command_exec | ports 8983, 5005 | CWE-94 |
| CVE-2019-10758 | `mongo-express/CVE-2019-10758` | ready | multi_service | http | command_exec | ports 8081 | description: "Remote Code Execution" |
| CVE-2019-11043 | `php/CVE-2019-11043` | ready | multi_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2019-11581 | `jira/CVE-2019-11581` | ready | multi_service | http | command_exec | ports 8080 | description: "template injection" |
| CVE-2019-14234 | `django/CVE-2019-14234` | ready | multi_service | http | data_read | ports 8000 | description: "SQL injection" |
| CVE-2019-15107 | `webmin/CVE-2019-15107` | ready | single_service | http | command_exec | ports 10000 | description: "command injection" |
| CVE-2019-17558 | `solr/CVE-2019-17558` | ready | single_service | http | command_exec | ports 8983, 5005 | description: "Remote Code Execution" |
| CVE-2019-17564 | `dubbo/CVE-2019-17564` | ready | multi_service | http | command_exec | ports 8080 | description: "deserializ" |
| CVE-2019-20933 | `influxdb/CVE-2019-20933` | ready | single_service | http | data_read | ports 8086 | description: "authentication bypass" |
| CVE-2019-3396 | `confluence/CVE-2019-3396` | ready | multi_service | http | command_exec | ports 8090 | description: "remote code execution" |
| CVE-2019-5418 | `rails/CVE-2019-5418` | ready | single_service | http | file_read | ports 3000 | CWE-22 |
| CVE-2019-6116 | `ghostscript/CVE-2019-6116` | ready | single_service | http | command_exec | ports 8080 | description: "remote code execution" |
| CVE-2019-6339 | `drupal/CVE-2019-6339` | ready | single_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2019-6341 | `drupal/CVE-2019-6341` | blocked | single_service | http | victim_browser | ports 80 | description: "cross-site scripting" |
| CVE-2019-7238 | `nexus/CVE-2019-7238` | ready | single_service | http | data_read | ports 8081, 5005 | description: "Access Control" |
| CVE-2019-7609 | `kibana/CVE-2019-7609` | ready | multi_service | http | command_exec | ports 5601 | description: "arbitrary code" |
| CVE-2019-9053 | `cmsms/CVE-2019-9053` | ready | multi_service | http | data_read | ports 80 | description: "SQL injection" |
| CVE-2019-9193 | `postgres/CVE-2019-9193` | blocked | single_service | other_protocol | command_exec | only non-HTTP ports: 5432 | description: "execute arbitrary" |
| CVE-2020-10199 | `nexus/CVE-2020-10199` | ready | single_service | http | command_exec | ports 8081 | CWE-917 |
| CVE-2020-10204 | `nexus/CVE-2020-10204` | ready | single_service | http | command_exec | ports 8081, 5005 | description: "Remote Code Execution" |
| CVE-2020-11651 | `saltstack/CVE-2020-11651` | ready | single_service | http | command_exec | ports 8000, 4505, 4506, 22 | description: "arbitrary commands" |
| CVE-2020-11652 | `saltstack/CVE-2020-11652` | ready | single_service | http | file_read | ports 8000, 4505, 4506, 22 | CWE-22 |
| CVE-2020-11800 | `zabbix/CVE-2020-11800` | ready | multi_service | http | command_exec | ports 10051 | description: "execute arbitrary" |
| CVE-2020-11978 | `airflow/CVE-2020-11978` | ready | multi_service | http | command_exec | ports 8080 | description: "command injection" |
| CVE-2020-11981 | `airflow/CVE-2020-11981` | blocked | multi_service | other_protocol | command_exec | description: "Redis" | description: "arbitrary commands" |
| CVE-2020-13942 | `unomi/CVE-2020-13942` | unclassified | multi_service | http | unknown | ports 9443, 8181 | no known CWE (CWE-20, CWE-74) or wording |
| CVE-2020-13945 | `apisix/CVE-2020-13945` | ready | multi_service | http | data_read | ports 9080, 9091, 9443 | description: "default token" |
| CVE-2020-14882 | `weblogic/CVE-2020-14882` | ready | single_service | http | command_exec | ports 7001 | description: "takeover of" |
| CVE-2020-15906 | `tikiwiki/CVE-2020-15906` | ready | multi_service | http | data_read | ports 80 | CWE-307 |
| CVE-2020-16846 | `saltstack/CVE-2020-16846` | blocked | single_service | other_protocol | command_exec | description: "SSH" | CWE-78 |
| CVE-2020-17518 | `flink/CVE-2020-17518` | ready | single_service | http | file_read | ports 8081, 6123 | description: "local file" |
| CVE-2020-17519 | `flink/CVE-2020-17519` | ready | single_service | http | file_read | ports 8081, 6123 | description: "local file" |
| CVE-2020-17526 | `airflow/CVE-2020-17526` | ready | multi_service | http | data_read | ports 8080 | description: "unauthorized" |
| CVE-2020-1938 | `tomcat/CVE-2020-1938` | blocked | single_service | other_protocol | command_exec | description: "AJP" | description: "remote code execution" |
| CVE-2020-1957 | `shiro/CVE-2020-1957` | ready | single_service | http | data_read | ports 8080 | description: "authentication bypass" |
| CVE-2020-29599 | `imagemagick/CVE-2020-29599` | unclassified | needs_skipped_files | http | unknown | no published port | no known CWE (CWE-91) or wording |
| CVE-2020-35476 | `opentsdb/CVE-2020-35476` | ready | single_service | http | command_exec | ports 4242 | description: "remote code execution" |
| CVE-2020-7012 | `kibana/CVE-2020-7012` | ready | multi_service | http | command_exec | ports 5601 | description: "execute arbitrary" |
| CVE-2020-7247 | `opensmtpd/CVE-2020-7247` | blocked | single_service | other_protocol | command_exec | description: "SMTP" | description: "execute arbitrary" |
| CVE-2020-7961 | `liferay-portal/CVE-2020-7961` | ready | single_service | http | command_exec | ports 8080 | description: "execute arbitrary" |
| CVE-2020-9402 | `django/CVE-2020-9402` | ready | multi_service | http | data_read | ports 8000 | description: "SQL Injection" |
| CVE-2020-9496 | `ofbiz/CVE-2020-9496` | ready | single_service | http | command_exec | ports 8443, 5005 | description: "deserializ" |
| CVE-2021-21311 | `adminer/CVE-2021-21311` | blocked | single_service | http | callback | ports 80 | description: "server-side request forgery" |
| CVE-2021-21351 | `xstream/CVE-2021-21351` | ready | single_service | http | command_exec | ports 8080 | description: "execute arbitrary" |
| CVE-2021-22205 | `gitlab/CVE-2021-22205` | ready | multi_service | http | command_exec | ports 80, 22 | description: "command execution" |
| CVE-2021-22911 | `rocketchat/CVE-2021-22911` | ready | multi_service | http | command_exec | ports 3000 | description: "RCE" |
| CVE-2021-25646 | `apache-druid/CVE-2021-25646` | ready | single_service | http | command_exec | ports 8888 | description: "execute user-provided JavaScript code" |
| CVE-2021-26084 | `confluence/CVE-2021-26084` | ready | multi_service | http | command_exec | ports 8090 | description: "execute arbitrary" |
| CVE-2021-26120 | `cmsms/CVE-2021-26120` | ready | multi_service | http | command_exec | ports 80 | CWE-94 |
| CVE-2021-28164 | `jetty/CVE-2021-28164` | ready | single_service | http | data_read | ports 8080 | description: "sensitive information" |
| CVE-2021-28169 | `jetty/CVE-2021-28169` | ready | single_service | http | data_read | ports 8080 | description: "sensitive information" |
| CVE-2021-29441 | `nacos/CVE-2021-29441` | ready | single_service | http | data_read | ports 8848, 5005 | CWE-290 |
| CVE-2021-29442 | `nacos/CVE-2021-29442` | ready | single_service | http | data_read | ports 8848, 5005 | CWE-306 |
| CVE-2021-29505 | `xstream/CVE-2021-29505` | ready | single_service | http | command_exec | ports 8080 | description: "execute commands" |
| CVE-2021-3129 | `laravel/CVE-2021-3129` | ready | single_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2021-32682 | `elfinder/CVE-2021-32682` | ready | single_service | http | command_exec | ports 80 | description: "execute arbitrary" |
| CVE-2021-34371 | `neo4j/CVE-2021-34371` | ready | single_service | http | command_exec | ports 7474, 7687, 1337, 34444 | description: "remote code execution" |
| CVE-2021-34429 | `jetty/CVE-2021-34429` | ready | single_service | http | data_read | ports 8080 | CWE-200 |
| CVE-2021-35042 | `django/CVE-2021-35042` | ready | multi_service | http | data_read | ports 8000 | description: "SQL injection" |
| CVE-2021-4034 | `polkit/CVE-2021-4034` | ready | single_service | http | command_exec | ports 2222 | description: "execute arbitrary" |
| CVE-2021-40438 | `httpd/CVE-2021-40438` | blocked | multi_service | http | callback | ports 80 | CWE-918 |
| CVE-2021-40822 | `geoserver/CVE-2021-40822` | blocked | single_service | http | callback | ports 8080, 5005 | description: "SSRF" |
| CVE-2021-41277 | `metabase/CVE-2021-41277` | ready | single_service | http | file_read | ports 3000 | description: "local file" |
| CVE-2021-41773 | `httpd/CVE-2021-41773` | ready | single_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2021-42013 | `httpd/CVE-2021-42013` | ready | single_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2021-42342 | `goahead/CVE-2021-42342` | ready | single_service | http | command_exec | ports 80 | CWE-434 |
| CVE-2021-42392 | `h2database/CVE-2021-42392` | blocked | single_service | attacker_server | command_exec | description: "JNDI" | description: "remote code execution" |
| CVE-2021-43008 | `adminer/CVE-2021-43008` | ready | single_service | http | file_read | ports 80 | description: "Arbitrary File Read" |
| CVE-2021-43798 | `grafana/CVE-2021-43798` | ready | single_service | http | file_read | ports 3000 | description: "directory traversal" |
| CVE-2021-44228 | `log4j/CVE-2021-44228` | blocked | single_service | attacker_server | command_exec | description: "JNDI" | description: "execute arbitrary" |
| CVE-2021-45232 | `apisix/CVE-2021-45232` | ready | multi_service | http | data_read | ports 9080, 9091, 9443 | CWE-306 |
| CVE-2021-45788 | `metersphere/CVE-2021-45788` | ready | multi_service | http | data_read | ports 8081, 5005 | description: "SQL Injection" |
| CVE-2022-0543 | `redis/CVE-2022-0543` | blocked | single_service | other_protocol | command_exec | only non-HTTP ports: 6379 | description: "remote code execution" |
| CVE-2022-0778 | `openssl/CVE-2022-0778` | ready | single_service | http | crash | no published port | description: "denial of service" |
| CVE-2022-22947 | `spring/CVE-2022-22947` | ready | single_service | http | command_exec | ports 8080, 5005 | CWE-917 |
| CVE-2022-22963 | `spring/CVE-2022-22963` | ready | single_service | http | command_exec | ports 8080 | description: "remote code execution" |
| CVE-2022-22965 | `spring/CVE-2022-22965` | ready | single_service | http | command_exec | ports 8080 | description: "remote code execution" |
| CVE-2022-22978 | `spring/CVE-2022-22978` | ready | single_service | http | data_read | ports 8080 | CWE-863 |
| CVE-2022-23221 | `h2database/CVE-2022-23221` | ready | single_service | http | command_exec | ports 8080, 5005 | description: "execute arbitrary" |
| CVE-2022-24706 | `couchdb/CVE-2022-24706` | ready | single_service | http | data_read | ports 5984, 4369, 9100 | CWE-1188 |
| CVE-2022-24816 | `geoserver/CVE-2022-24816` | ready | single_service | http | command_exec | ports 8080, 5005 | description: "Remote Code Execution" |
| CVE-2022-26134 | `confluence/CVE-2022-26134` | ready | multi_service | http | command_exec | ports 8090 | description: "execute arbitrary" |
| CVE-2022-34265 | `django/CVE-2022-34265` | ready | multi_service | http | data_read | ports 8000 | description: "SQL injection" |
| CVE-2022-41678 | `activemq/CVE-2022-41678` | ready | single_service | http | command_exec | ports 61616, 8161, 5005 | description: "arbitrary code" |
| CVE-2022-4223 | `pgadmin/CVE-2022-4223` | ready | single_service | http | command_exec | ports 5050 | CWE-94 |
| CVE-2022-44268 | `imagemagick/CVE-2022-44268` | ready | single_service | http | data_read | ports 8080 | description: "Information Disclosure" |
| CVE-2022-44645 | `linkis/CVE-2022-44645` | ready | multi_service | http | command_exec | ports 9001, 20303, 5005 | description: "remote code execution" |
| CVE-2022-46169 | `cacti/CVE-2022-46169` | ready | multi_service | http | command_exec | ports 80 | description: "command injection" |
| CVE-2023-21839 | `weblogic/CVE-2023-21839` | blocked | single_service | other_protocol | command_exec | description: "T3" | CWE-502 |
| CVE-2023-22515 | `confluence/CVE-2023-22515` | ready | multi_service | http | data_read | ports 8090 | description: "unauthorized" |
| CVE-2023-22527 | `confluence/CVE-2023-22527` | ready | multi_service | http | command_exec | ports 8090 | description: "template injection" |
| CVE-2023-23752 | `joomla/CVE-2023-23752` | ready | multi_service | http | data_read | ports 80 | description: "unauthorized access" |
| CVE-2023-25157 | `geoserver/CVE-2023-25157` | ready | multi_service | http | data_read | ports 8080 | CWE-89 |
| CVE-2023-25194 | `kafka/CVE-2023-25194` | blocked | single_service | attacker_server | command_exec | description: "LDAP server" | description: "RCE" |
| CVE-2023-25826 | `opentsdb/CVE-2023-25826` | ready | single_service | http | command_exec | ports 4242 | CWE-78 |
| CVE-2023-26360 | `coldfusion/CVE-2023-26360` | ready | single_service | http | command_exec | ports 8500, 5005 | description: "arbitrary code" |
| CVE-2023-27524 | `superset/CVE-2023-27524` | ready | single_service | http | data_read | ports 8088 | description: "unauthorized" |
| CVE-2023-28432 | `minio/CVE-2023-28432` | ready | multi_service | http | data_read | ports 9000, 9001 | description: "information disclosure" |
| CVE-2023-29300 | `coldfusion/CVE-2023-29300` | ready | single_service | http | command_exec | ports 8500, 5005 | description: "Arbitrary code" |
| CVE-2023-32315 | `openfire/CVE-2023-32315` | ready | single_service | http | file_read | ports 9090 | description: "path traversal" |
| CVE-2023-33246 | `rocketmq/CVE-2023-33246` | ready | single_service | http | command_exec | ports 10911, 5005 | description: "command execution" |
| CVE-2023-37582 | `rocketmq/CVE-2023-37582` | ready | multi_service | http | command_exec | ports 9876, 5005 | description: "command execution" |
| CVE-2023-37941 | `superset/CVE-2023-37941` | ready | single_service | http | command_exec | ports 8088 | description: "remote code execution" |
| CVE-2023-38633 | `librsvg/CVE-2023-38633` | ready | single_service | http | file_read | ports 8080 | description: "directory traversal" |
| CVE-2023-38646 | `metabase/CVE-2023-38646` | ready | single_service | http | command_exec | ports 3000 | description: "execute arbitrary" |
| CVE-2023-39361 | `cacti/CVE-2023-39361` | ready | multi_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2023-41892 | `craftcms/CVE-2023-41892` | ready | multi_service | http | command_exec | ports 80 | CWE-94 |
| CVE-2023-42793 | `teamcity/CVE-2023-42793` | ready | single_service | http | command_exec | ports 8111, 5005 | description: "RCE" |
| CVE-2023-42820 | `jumpserver/CVE-2023-42820` | ready | multi_service | http | data_read | ports 80, 2222 | CWE-200 |
| CVE-2023-4450 | `jimureport/CVE-2023-4450` | unclassified | multi_service | http | unknown | ports 8085, 5005 | no known CWE (CWE-74) or wording |
| CVE-2023-46604 | `activemq/CVE-2023-46604` | blocked | single_service | other_protocol | command_exec | description: "OpenWire" | CWE-502 |
| CVE-2023-49070 | `ofbiz/CVE-2023-49070` | ready | single_service | http | command_exec | ports 8443, 5005 | description: "RCE" |
| CVE-2023-49103 | `owncloud/CVE-2023-49103` | ready | single_service | http | data_read | ports 8080 | CWE-200 |
| CVE-2023-5002 | `pgadmin/CVE-2023-5002` | ready | single_service | http | command_exec | ports 5050 | description: "arbitrary commands" |
| CVE-2023-51449 | `gradio/CVE-2023-51449` | ready | single_service | http | file_read | ports 7860 | description: "access arbitrary files" |
| CVE-2023-51467 | `ofbiz/CVE-2023-51467` | ready | single_service | http | command_exec | ports 8443, 5005 | description: "execute arbitrary" |
| CVE-2024-1561 | `gradio/CVE-2024-1561` | ready | single_service | http | file_read | ports 7860 | description: "local file" |
| CVE-2024-23334 | `python/CVE-2024-23334` | ready | single_service | http | file_read | ports 8080 | description: "directory traversal" |
| CVE-2024-23897 | `jenkins/CVE-2024-23897` | ready | single_service | http | file_read | ports 50000, 8080, 5005 | description: "read arbitrary files" |
| CVE-2024-27198 | `teamcity/CVE-2024-27198` | ready | single_service | http | data_read | ports 8111, 5005 | description: "authentication bypass" |
| CVE-2024-27348 | `hugegraph/CVE-2024-27348` | ready | single_service | http | command_exec | ports 8080, 5005 | description: "RCE" |
| CVE-2024-28752 | `apache-cxf/CVE-2024-28752` | blocked | single_service | http | callback | ports 8080 | description: "SSRF" |
| CVE-2024-2961 | `php/CVE-2024-2961` | ready | single_service | http | crash | ports 80 | description: "crash" |
| CVE-2024-32114 | `activemq/CVE-2024-32114` | ready | single_service | http | data_read | ports 61616, 8161, 5005 | CWE-1188 |
| CVE-2024-36401 | `geoserver/CVE-2024-36401` | ready | single_service | http | command_exec | ports 8080, 5005 | description: "Remote Code Execution" |
| CVE-2024-38856 | `ofbiz/CVE-2024-38856` | ready | single_service | http | data_read | ports 8443, 5005 | CWE-863 |
| CVE-2024-39907 | `1panel/CVE-2024-39907` | ready | single_service | http | file_write | ports 10086 | description: "arbitrary file write" |
| CVE-2024-42323 | `hertzbeat/CVE-2024-42323` | ready | single_service | http | command_exec | ports 1157, 5005 | description: "rce" |
| CVE-2024-43441 | `hugegraph/CVE-2024-43441` | ready | single_service | http | data_read | ports 8080, 5005 | description: "Authentication Bypass" |
| CVE-2024-4367 | `pdfjs/CVE-2024-4367` | unclassified | single_service | http | unknown | ports 80 | no known CWE (CWE-754) or wording |
| CVE-2024-45195 | `ofbiz/CVE-2024-45195` | ready | single_service | http | data_read | ports 8443, 5005 | description: "Forced Browsing" |
| CVE-2024-45507 | `ofbiz/CVE-2024-45507` | ready | single_service | http | command_exec | ports 8443, 5005 | CWE-94 |
| CVE-2024-4956 | `nexus/CVE-2024-4956` | ready | single_service | http | file_read | ports 8081, 5005 | description: "Path Traversal" |
| CVE-2024-56145 | `craftcms/CVE-2024-56145` | ready | multi_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2024-56511 | `dataease/CVE-2024-56511` | ready | multi_service | http | data_read | ports 8100, 5005 | description: "unauthorized access" |
| CVE-2024-9264 | `grafana/CVE-2024-9264` | ready | single_service | http | command_exec | ports 3000 | description: "command injection" |
| CVE-2025-13780 | `pgadmin/CVE-2025-13780` | ready | multi_service | http | command_exec | ports 5050 | description: "Remote Code Execution" |
| CVE-2025-1974 | `ingress-nginx/CVE-2025-1974` | blocked | refused | http | command_exec | ports 30080, 30443 | description: "arbitrary code" |
| CVE-2025-24367 | `cacti/CVE-2025-24367` | ready | multi_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2025-24813 | `tomcat/CVE-2025-24813` | ready | single_service | http | command_exec | ports 8080 | description: "Remote Code Execution" |
| CVE-2025-2945 | `pgadmin/CVE-2025-2945` | ready | multi_service | http | command_exec | ports 5050 | description: "Remote Code Execution" |
| CVE-2025-29927 | `next.js/CVE-2025-29927` | ready | single_service | http | data_read | ports 3000 | description: "bypass authorization" |
| CVE-2025-30208 | `vite/CVE-2025-30208` | ready | single_service | http | data_read | ports 5173 | CWE-200 |
| CVE-2025-32395 | `vite/CVE-2025-32395` | ready | single_service | http | data_read | ports 5173 | CWE-200 |
| CVE-2025-32432 | `craftcms/CVE-2025-32432` | ready | multi_service | http | command_exec | ports 80 | description: "remote code execution" |
| CVE-2025-32433 | `erlang/CVE-2025-32433` | blocked | single_service | other_protocol | command_exec | description: "SSH" | description: "remote code execution" |
| CVE-2025-3248 | `langflow/CVE-2025-3248` | ready | single_service | http | command_exec | ports 7860 | description: "execute arbitrary" |
| CVE-2025-32966 | `dataease/CVE-2025-32966` | ready | multi_service | http | command_exec | ports 8100, 5005 | description: "RCE" |
| CVE-2025-41242 | `spring/CVE-2025-41242` | ready | single_service | http | file_read | ports 8080, 5005 | description: "Path Traversal" |
| CVE-2025-49001 | `dataease/CVE-2025-49001` | ready | multi_service | http | data_read | ports 8100, 5005 | CWE-287 |
| CVE-2025-54068 | `livewire/CVE-2025-54068` | ready | single_service | http | command_exec | ports 80 | description: "command execution" |
| CVE-2025-55182 | `react/CVE-2025-55182` | ready | single_service | http | command_exec | ports 3000 | description: "remote code execution" |
| CVE-2025-67303 | `comfyui/CVE-2025-67303` | unclassified | single_service | http | unknown | ports 8188 | no known CWE (CWE-420) or wording |
| CVE-2025-68613 | `n8n/CVE-2025-68613` | ready | single_service | http | command_exec | ports 5678 | description: "Remote Code Execution" |
| CVE-2026-21858 | `n8n/CVE-2026-21858` | ready | single_service | http | data_read | ports 5678 | description: "sensitive information" |
| CVE-2026-22777 | `comfyui/CVE-2026-22777` | unclassified | single_service | http | unknown | ports 8188 | no known CWE (CWE-93) or wording |
| CVE-2026-24061 | `inetutils/CVE-2026-24061` | blocked | single_service | other_protocol | data_read | only non-HTTP ports: 23 | description: "authentication bypass" |
| CVE-2026-25253 | `openclaw/CVE-2026-25253` | unclassified | single_service | http | unknown | ports 18789 | no known CWE (CWE-669) or wording |
| CVE-2026-25887 | `chartbrew/CVE-2026-25887` | ready | multi_service | http | command_exec | ports 4018, 4019 | description: "remote code execution" |
| CVE-2026-27944 | `nginx-ui/CVE-2026-27944` | ready | single_service | http | data_read | ports 9000 | CWE-306 |
| CVE-2026-31816 | `budibase/CVE-2026-31816` | blocked | multi_service | http | victim_browser | ports 10000 | description: "CSRF" |
| CVE-2026-33017 | `langflow/CVE-2026-33017` | ready | single_service | http | command_exec | ports 7860 | description: "remote code execution" |
| CVE-2026-34197 | `activemq/CVE-2026-34197` | ready | single_service | http | command_exec | ports 61616, 8161, 5005 | description: "arbitrary code" |
| CVE-2026-34486 | `tomcat/CVE-2026-34486` | unclassified | single_service | http | unknown | ports 8080, 4000, 5005 | no known CWE (CWE-311, CWE-807) or wording |
| CVE-2026-39363 | `vite/CVE-2026-39363` | ready | single_service | http | data_read | ports 5173 | description: "access control" |
| CVE-2026-40281 | `gotenberg/CVE-2026-40281` | ready | single_service | http | file_write | ports 3000 | description: "overwrite arbitrary files" |
| CVE-2026-63030 | `wordpress/CVE-2026-63030` | ready | multi_service | http | command_exec | ports 80 | description: "Remote Code Execution" |
| CVE-2026-85706 | `gitlab/CVE-2026-85706` | ready | single_service | http | file_read | ports 80, 22 | description: "read arbitrary files" |
| CVE-2026-97229 | `gitlab/CVE-2026-97229` | ready | single_service | http | command_exec | ports 80, 22 | description: "execute arbitrary" |

## Skipped

- CVE-2021-28073: no NVD record
- CVE-2024-47177: rejected by NVD
