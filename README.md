<p align="center">
  <img src="./Halcyonic-Research-Trophy.svg" alt="Halcyonic Research Trophy" width="320">
</p>

<h1 align="center">Trophies</h1>

<p align="center">
  A record of zero-day vulnerabilities discovered and disclosed by Halcyonic, including assigned CVEs and published reports.
</p>

## Contents

- [CVEs](#cves)
  - [2024](#2024)
  - [2023](#2023)
  - [2022](#2022)
  - [2019](#2019)
- [Additional Discovered Vulnerabilities](#additional-discovered-vulnerabilities)

## CVEs

### 2024

| CVE | Project | Vulnerability | Reference |
| --- | --- | --- | --- |
| [CVE-2024-30898](https://github.com/howerj/libforth/issues/5) | Libforth v4.0 | Out-of-bounds read in `check_is_asciiz` (`libforth/libforth.c`, line 1436) | [Issue #5](https://github.com/howerj/libforth/issues/5) |
| [CVE-2024-30899](https://github.com/howerj/libforth/issues/5) | Libforth v4.0 | Out-of-bounds read in `print_stack` (`libforth.c`, line 1481) | [Issue #5](https://github.com/howerj/libforth/issues/5) |
| [CVE-2024-30900](https://github.com/howerj/libforth/issues/5) | Libforth v4.0 | Stack-based buffer overflow in `print_cell` (`libforth.c`, line 1367) | [Issue #5](https://github.com/howerj/libforth/issues/5) |
| [CVE-2024-30901](https://github.com/howerj/libforth/issues/5) | Libforth v4.0 | Out-of-bounds read in `match` (`libforth.c`, line 1306) | [Issue #5](https://github.com/howerj/libforth/issues/5) |
| [CVE-2024-30902](https://github.com/howerj/libforth/issues/5) | Libforth v4.0 | Out-of-bounds write in `compile` (`libforth.c`, line 1241) | [Issue #5](https://github.com/howerj/libforth/issues/5) |
| [CVE-2024-30903](https://github.com/howerj/libforth/issues/5) | Libforth v4.0 | Out-of-bounds read in `forth_run` (`libforth/libforth.c`) | [Issue #5](https://github.com/howerj/libforth/issues/5) |
| [CVE-2024-30907](https://github.com/howerj/libforth/issues/5) | Libforth v4.0 | Out-of-bounds read in `forth_get_char` (`libforth.c`) | [Issue #5](https://github.com/howerj/libforth/issues/5) |
| [CVE-2024-27540](https://github.com/chatziko/lci/issues/14) | Lambda Calculus Interpreter | Invalid pointer dereference in `fix_precedence` (`parser.c`, line 95) | [Issue #14](https://github.com/chatziko/lci/issues/14) |
| [CVE-2024-27541](https://github.com/chatziko/lci/issues/14) | Lambda Calculus Interpreter | Invalid pointer dereference in `create_bracket` (`parser.c`, line 162) | [Issue #14](https://github.com/chatziko/lci/issues/14) |
| [CVE-2024-27542](https://github.com/chatziko/lci/issues/14) | Lambda Calculus Interpreter | Invalid pointer dereference in `termRemoveOper` (`termproc.c`, line 632) | [Issue #14](https://github.com/chatziko/lci/issues/14) |
| [CVE-2024-27543](https://github.com/chatziko/lci/issues/14) | Lambda Calculus Interpreter | Stack buffer overflow in `execSystemCmd` (`run.c`, line 224) | [Issue #14](https://github.com/chatziko/lci/issues/14) |
| [CVE-2024-24340](https://www.cve.org/CVERecord?id=CVE-2024-24340) | Pico HTTP Server | Null pointer dereference in `respond` (`httpd.c`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2024-24340) |
| [CVE-2024-24341](https://www.cve.org/CVERecord?id=CVE-2024-24341) | Cherry HTTP Server | Out-of-bounds read in `get_file_type` (`http.c`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2024-24341) |
| [CVE-2024-24342](https://www.cve.org/CVERecord?id=CVE-2024-24342) | Pico HTTP Server | Off-by-one buffer overflow in `respond` (`httpd.c`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2024-24342) |
| [CVE-2024-24343](https://www.cve.org/CVERecord?id=CVE-2024-24343) | Lotos HTTP Server | Use-after-free in `buffer_end` (`buffer.h`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2024-24343) |
| [CVE-2024-22086](https://www.cve.org/CVERecord?id=CVE-2024-22086) | Cherry HTTP Server | Remote stack buffer overflow in `handle_request()` (`http.c`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2024-22086) |
| [CVE-2024-22087](https://www.cve.org/CVERecord?id=CVE-2024-22087) | Pico HTTP Server | Remote stack buffer overflow in `route()` (`main.c`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2024-22087) |
| [CVE-2024-22088](https://www.cve.org/CVERecord?id=CVE-2024-22088) | Lotos HTTP Server | Use-after-free in `buffer_avail` (`buffer.h`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2024-22088) |

### 2023

| CVE | Project | Vulnerability | Reference |
| --- | --- | --- | --- |
| [CVE-2023-52729](https://www.cve.org/CVERecord?id=CVE-2023-52729) | SimpleNetwork TCP Server | Global buffer overflow | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2023-52729) |
| [CVE-2023-52266](https://www.cve.org/CVERecord?id=CVE-2023-52266) | ehttp (commit `716ff7a`) | Use-after-free in `read_func` (`epoll_socket.cpp`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2023-52266) |
| [CVE-2023-52267](https://www.cve.org/CVERecord?id=CVE-2023-52267) | ehttp (commit `716ff7a`) | Out-of-bounds read in `_log` (`simple_log.cpp`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2023-52267) |
| [CVE-2023-51771](https://www.cve.org/CVERecord?id=CVE-2023-51771) | MicroHTTPServer | Off-by-one global buffer overflow in `_ParseHeader` (`lib/server.c`) | [CVE Record](https://www.cve.org/CVERecord?id=CVE-2023-51771) |
| [CVE-2023-50965](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-50965) | MicroHttpServer | Remote buffer overflow in `_ReadStaticFiles` (`lib/middleware.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-50965) |
| [CVE-2023-48025](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-48025) | Liblisp | Out-of-bounds read in `get_length` (`eval.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-48025) |
| [CVE-2023-48024](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-48024) | Liblisp | Use-after-free in `hash_destroy` (`hash.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-48024) |
| [CVE-2023-40294](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-40294) | Libboron 2.0.8 | Heap buffer overflow in `ur_parseBlockI` (`i_parse_blk.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-40294) |
| [CVE-2023-40295](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-40295) | Libboron 2.0.8 | Heap buffer overflow in `ur_strInitUtf8` (`string.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-40295) |
| [CVE-2023-40296](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-40296) | async-sockets-cpp v0.3.1 | Off-by-one stack buffer overflow (`udpsocket.hpp`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-40296) |
| [CVE-2023-38632](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-38632) | async-sockets-cpp v0.3.1 | Stack buffer overflow (`tcpsocket.hpp`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-38632) |
| [CVE-2023-38434](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-38434) | xHTTP | Double free in `close_connection` (`xhttp.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-38434) |

### 2022

| CVE | Project | Vulnerability | Reference |
| --- | --- | --- | --- |
| [CVE-2022-44311](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44311) | html2xhtml v1.3 | Out-of-bounds read | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44311) |
| [CVE-2022-44312](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44312) | PicoC v3.2.2 | Heap overflow in `ExpressionCoerceInteger` (`expression.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44312) |
| [CVE-2022-44313](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44313) | PicoC v3.2.2 | Heap overflow in `ExpressionCoerceUnsignedInteger` (`expression.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44313) |
| [CVE-2022-44314](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44314) | PicoC v3.2.2 | Heap overflow in `StringStrncpy` (`cstdlib/string.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44314) |
| [CVE-2022-44315](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44315) | PicoC v3.2.2 | Heap overflow in `ExpressionAssign` (`expression.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44315) |
| [CVE-2022-44316](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44316) | PicoC v3.2.2 | Heap overflow in `LexGetStringConstant` (`lex.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44316) |
| [CVE-2022-44317](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44317) | PicoC v3.2.2 | Heap overflow in `StdioOutPutc` (`cstdlib/stdio.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44317) |
| [CVE-2022-44318](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44318) | PicoC v3.2.2 | Heap overflow in `StringStrcat` (`cstdlib/string.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44318) |
| [CVE-2022-44319](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44319) | PicoC v3.2.2 | Heap overflow in `StdioBasePrintf` (`cstdlib/string.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44319) |
| [CVE-2022-44320](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44320) | PicoC v3.2.2 | Heap overflow in `ExpressionCoerceFP` (`expression.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44320) |
| [CVE-2022-44321](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44321) | PicoC v3.2.2 | Heap overflow in `LexSkipComment` (`lex.c`) | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-44321) |
| [CVE-2022-43343](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-43343) | N-Prolog v1.91 | Global buffer overflow | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-43343) |
| [CVE-2022-41220](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-41220) | md2roff v1.9 | Buffer overflow | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-41220) |
| [CVE-2022-36752](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-36752) | png2webp v1.0.4 | Out-of-bounds write | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-36752) |
| [CVE-2022-36234](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-36234) | SimpleNetwork TCP Server | Double free | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-36234) |
| [CVE-2022-34913](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-34913) | md2roff v1.7 | Buffer overflow | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-34913) |
| [CVE-2022-34556](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-34556) | PicoC v3.2.2 | Null pointer dereference | [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-34556) |

### 2019

| Advisory | Project | Vulnerability | Reference |
| --- | --- | --- | --- |
| ICSA-19-113-01 | Rockwell Automation MicroLogix 1400 and CompactLogix 5370 Controllers | Open redirect | [CISA Advisory](https://www.cisa.gov/uscert/ics/advisories/ICSA-19-113-01) |

## Additional Discovered Vulnerabilities

| Project | Vulnerability | Reference |
| --- | --- | --- |
| N-Prolog v1.94 | Out-of-bounds read in `add_data()` (`data.c`) | [Issue #78](https://github.com/sasagawa888/nprolog/issues/78) |
| N-Prolog v1.94 | Out-of-bounds read in `prove_all()` (`main.c`) | [Issue #78](https://github.com/sasagawa888/nprolog/issues/78) |
| N-Prolog v1.94 | Stack exhaustion in `deref()` (`data.c`) | [Issue #78](https://github.com/sasagawa888/nprolog/issues/78) |
| N-Prolog v1.94 | Null pointer dereference in `prove()` (`main.c`) | [Issue #78](https://github.com/sasagawa888/nprolog/issues/78) |
| N-Prolog v1.94 | Null pointer dereference in `b_consult()` (`builtin.c`) | [Issue #78](https://github.com/sasagawa888/nprolog/issues/78) |
| N-Prolog v1.94 | Out-of-bounds read in `o_define()` (`builtin.c`) | [Issue #78](https://github.com/sasagawa888/nprolog/issues/78) |
| Shibatch Sample Rate Converter (SSRC) | Divide-by-zero | [Issue #9](https://github.com/shibatch/SSRC/issues/9) |
| LCI v0.10.5 | Null pointer dereference | [Issue #79](https://github.com/justinmeza/lci/issues/79) |
| LCI v0.10.5 | Out-of-bounds read | [Issue #79](https://github.com/justinmeza/lci/issues/79) |
| Mechanical Keyboard Finder v4.31 | Cross-site scripting (XSS) | [Write-up](https://halcyonic.net/2020-01-23-mk-zero-day/) |
| N-Prolog v1.90 | Crash | [Issue #74](https://github.com/sasagawa888/nprolog/issues/74) |
