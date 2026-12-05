# Lab 4 — Active Footprinting on Self-Owned Vulnerable Machines

![Course](https://img.shields.io/badge/Course-IKB21403%20Vulnerability%20Analysis-blue)
![Lab](https://img.shields.io/badge/Lab-4%20Active%20Footprinting-green)
![Tools](https://img.shields.io/badge/Tools-Nmap%20%7C%20curl%20%7C%20WhatWeb-orange)
![Environment](https://img.shields.io/badge/Environment-Local%20Docker%20(owned)-red)

| | |
|---|---|
| **Name** | Siti Nurzulyana binti Yusree |
| **Student ID** | 52215125509 |
| **Class / Group** | L01-B04 |
| **Course** | IKB21403 / IKB21004 — Vulnerability Analysis |
| **Lecturer** | Ts. Adani Kamal |
| **Lab Title** | Lab 4 — Active Footprinting |

---

## Table of Contents

1. [Objective](#1-objective)
2. [Scope and Ethical Note](#2-scope-and-ethical-note)
3. [Lab Setup / Environment](#3-lab-setup--environment)
4. [Reconnaissance of My Own Host](#4-reconnaissance-of-my-own-host)
5. [Active Footprinting Activities](#5-active-footprinting-activities)
   - [Activity 1 — Host Discovery](#activity-1--host-discovery)
   - [Activity 2 — Service & Version Detection](#activity-2--service--version-detection)
   - [Activity 3 — Default NSE Script Scan](#activity-3--default-nse-script-scan)
   - [Activity 4 — Full TCP Port Scan](#activity-4--full-tcp-port-scan)
   - [Activity 5 — Banner Grabbing (HTTP Headers)](#activity-5--banner-grabbing-http-headers)
   - [Activity 6 — Web Technology Fingerprinting](#activity-6--web-technology-fingerprinting)
   - [Activity 7 — HTTP Enumeration & robots.txt](#activity-7--http-enumeration--robotstxt)
   - [Activity 8 — Manual Browser Inspection](#activity-8--manual-browser-inspection)
6. [Summary of Findings](#6-summary-of-findings)
7. [Limitations](#7-limitations)
8. [References](#8-references)

---

## 1. Objective

The aim of this lab is to perform **active footprinting** against vulnerable machines that I set up and own, and to document what each scan reveals about the target before any exploitation stage. Unlike passive footprinting (Lab 3), active footprinting sends packets directly to the target, so the host can see the traffic. For that reason the whole exercise has to run against systems I control.

Concretely, I wanted to answer four questions about each target: which hosts are alive, which ports and services are exposed, what versions and technologies are running, and what that exposure means from an attacker's point of view.

## 2. Scope and Ethical Note

Every target in this report runs **locally on my own machine** inside Docker containers on the `172.17.0.0/16` bridge network. No public domain, no third-party server, and no system belonging to anyone else was scanned. The two intentionally vulnerable applications used are:

- **DVWA** (Damn Vulnerable Web Application) — `172.17.0.2`
- **OWASP Juice Shop** — `172.17.0.3`

Both are published specifically for security training, and running them on an isolated Docker bridge keeps the whole activity contained to my laptop.

## 3. Lab Setup / Environment

I used Kali Linux (running in VirtualBox) as the attacking host and pulled two vulnerable web applications as Docker containers. DVWA was mapped to port 80 and Juice Shop to port 3000.

**Commands used:**

```bash
sudo systemctl start docker
sudo docker run -d -p 80:80 vulnerables/web-dvwa
sudo docker run -d -p 3000:3000 bkimminich/juice-shop
sudo docker ps
```

![Pulling and running the DVWA container](images/p1-01-docker-run-dvwa.png)

![Pulling and running the Juice Shop container](images/p1-02-docker-run-juiceshop.png)

Both images downloaded and started successfully (each command returned a long container ID, which means the container is running in detached mode).

**Verifying the containers are up:**

```bash
sudo docker ps
```

![docker ps showing both containers up](images/p1-03-docker-ps.png)

`docker ps` confirms two containers with status **Up**: `bkimminich/juice-shop` (port 3000) and `vulnerables/web-dvwa` (port 80).

**Finding the IP address of each container:**

```bash
sudo docker inspect -f '{{.Name}} - {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $(sudo docker ps -q)
```

![docker inspect showing container IPs](images/p1-04-docker-inspect.png)

This gives me the real target addresses on the Docker bridge:

| Container | Application | IP Address | Port |
|---|---|---|---|
| pensive_neumann | DVWA | `172.17.0.2` | 80 |
| fervent_nash | OWASP Juice Shop | `172.17.0.3` | 3000 |

## 4. Reconnaissance of My Own Host

Before scanning the targets, I documented the attacking machine so there is a clear record of where the traffic originates from.

```bash
ip -br addr
ip route
hostname
uname -a
nmap --version
```

![ip -br addr output](images/p2-01-ip-addr.png)

![ip route output](images/p2-02-ip-route.png)

![hostname output](images/p2-03-hostname.png)

![uname -a output](images/p2-04-uname.png)

![nmap --version output](images/p2-05-nmap-version.png)

**What this tells me about my own host:**

- My Kali box sits on two relevant networks. `eth0` has `10.0.2.15/24` (the VirtualBox NAT network), and `docker0` has `172.17.0.1/16`, which is the gateway for the Docker bridge where both targets live.
- The routing table confirms that anything going to `172.17.0.0/16` is sent out through `docker0` — so my scans to the targets never leave the host.
- Hostname is `kali`, kernel is `Linux 6.18.12+kali-amd64` (x86_64).
- Nmap version is **7.98**, which matters because the report should state the exact tool version used.

## 5. Active Footprinting Activities

Each activity below follows the same format: the command, the evidence (screenshot), the finding, where it came from, the timestamp shown in the scan, my interpretation, and a confidence rating. The VirtualBox guest clock displays time in the `-0500` offset; local Malaysia time (UTC+8) when these scans ran was roughly **11:07–11:15, 5 December 2026**.

### Activity 1 — Host Discovery

**Command:**
```bash
nmap -sn 172.17.0.0/24
```

![nmap -sn host discovery](images/p2-06-host-discovery.png)

- **Finding:** Three hosts are alive on the bridge — `172.17.0.1` (the Docker host/gateway), `172.17.0.2`, and `172.17.0.3`.
- **Source:** Nmap 7.98 ping sweep (`-sn`, no port scan) against `172.17.0.0/24`.
- **Timestamp:** 2026-12-04 22:07 (-0500).
- **Interpretation:** The two live addresses `.2` and `.3` match exactly what `docker inspect` reported, so I know my two targets are reachable before I spend time on deeper scans. The MAC addresses are shown as "Unknown" because they are virtual Docker interfaces, not real hardware vendors.
- **Confidence:** **High** — the result is cross-checked against the Docker inspection in Part 3.

### Activity 2 — Service & Version Detection

**Command:**
```bash
nmap -sV 172.17.0.2
nmap -sV 172.17.0.3
```

![nmap -sV against DVWA](images/p3-01-sV-dvwa.png)

![nmap -sV against Juice Shop](images/p3-02-sV-juiceshop.png)

- **Finding:** DVWA exposes `80/tcp` running **Apache httpd 2.4.25 ((Debian))**. Juice Shop exposes `3000/tcp`; Nmap could not match it to a known signature (labelled `ppp?`), but the returned banner contains clear markers — `OWASP Juice Shop`, `X-Recruiting: /#/jobs`, and the MIT licence header.
- **Source:** Nmap 7.98 version detection (`-sV`) against each target.
- **Timestamp:** DVWA 2026-12-04 22:08; Juice Shop 22:09 (-0500).
- **Interpretation:** The DVWA web server advertises a fairly old Apache 2.4.25 on Debian, which is useful for later vulnerability mapping. For Juice Shop, the "unrecognised service" is expected — it is a Node.js/Express application and the default HTTP probe does not cleanly fingerprint it, but the HTML in the response leaves no doubt about what it is.
- **Confidence:** **High** for DVWA (clean version string); **Medium** for the Juice Shop *version* specifically, since Nmap did not return an exact release number — the identity is confirmed by the banner, the exact version is not.

### Activity 3 — Default NSE Script Scan

**Command:**
```bash
nmap -sC -sV 172.17.0.2
nmap -sC -sV 172.17.0.3
```

![nmap -sC -sV against DVWA](images/p3-03-sC-dvwa.png)

![nmap -sC -sV against Juice Shop (part 1)](images/p3-04-sC-juiceshop-1.png)

![nmap -sC -sV against Juice Shop (part 2)](images/p3-05-sC-juiceshop-2.png)

- **Finding:** The default scripts pulled out much more detail on DVWA: page title `Login :: Damn Vulnerable Web Application (DVWA) v1.10`, `http-server-header: Apache/2.4.25 (Debian)`, a `robots.txt` with one disallowed entry, and a cookie issue — `PHPSESSID` has the **httponly flag not set**. For Juice Shop the scripts captured the full response headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy: payment=(self)`, and the page title `OWASP Juice Shop`.
- **Source:** Nmap 7.98 with default NSE scripts (`-sC`) plus version detection.
- **Timestamp:** DVWA 2026-12-04 22:09; Juice Shop 22:10 (-0500).
- **Interpretation:** This is the most informative single scan. The missing `httponly` flag on DVWA's session cookie is a genuine finding — it means client-side JavaScript could read the session cookie, which matters for XSS-based session theft. The DVWA version `v1.10` is now confirmed, which lets me look up known issues for that exact release. Juice Shop, by contrast, ships sensible security headers, so its weaknesses live in the application logic rather than its HTTP configuration.
- **Confidence:** **High** — the version, title, and cookie behaviour are all stated directly by the server.

### Activity 4 — Full TCP Port Scan

**Command:**
```bash
nmap -p- 172.17.0.2
nmap -p- 172.17.0.3
```

![nmap -p- against DVWA](images/p3-06-allports-dvwa.png)

![nmap -p- against Juice Shop](images/p3-07-allports-juiceshop.png)

- **Finding:** Across all 65,535 TCP ports, DVWA has only `80/tcp` open and Juice Shop has only `3000/tcp` open. Everything else is closed.
- **Source:** Nmap 7.98 full-range scan (`-p-`) against each target.
- **Timestamp:** both 2026-12-04 22:11 (-0500).
- **Interpretation:** A default Nmap scan only checks the top 1,000 ports, so I ran `-p-` to be sure nothing is hiding on a high port. The result confirms a very small attack surface — one service per host. This is a useful negative finding: there is no SSH, no database port, nothing exposed beyond the single web application on each container.
- **Confidence:** **High** — the full port range was scanned, not a sample.

### Activity 5 — Banner Grabbing (HTTP Headers)

**Command:**
```bash
curl -I http://172.17.0.2
curl -I http://172.17.0.3:3000
```

![curl -I against DVWA](images/p3-08-curl-dvwa.png)

![curl -I against Juice Shop](images/p3-09-curl-juiceshop.png)

- **Finding:** DVWA returns `HTTP/1.1 302 Found`, `Server: Apache/2.4.25 (Debian)`, sets `PHPSESSID` plus a `security=low` cookie, and redirects to `login.php`. Juice Shop returns `HTTP/1.1 200 OK` with no `Server` header at all, `Content-Length: 9984`, and the same security headers seen earlier.
- **Source:** `curl -I` (HTTP HEAD request) against each target.
- **Timestamp:** `Date` header reads `Sat, 05 Dec 2026 03:12:37 GMT` (DVWA) and `03:12:45 GMT` (Juice Shop) — i.e. ~11:12 Malaysia time.
- **Interpretation:** Two things stand out. First, DVWA leaks its exact server software in the `Server` header, while Juice Shop deliberately hides it — a clear difference in hardening between the two. Second, DVWA's `security=low` cookie tells me the application's built-in difficulty is set to low, which is relevant context for any follow-up testing.
- **Confidence:** **High** — the headers come straight from the servers' own responses.

### Activity 6 — Web Technology Fingerprinting

**Command:**
```bash
whatweb http://172.17.0.2
whatweb http://172.17.0.3:3000
```

![whatweb against DVWA](images/p3-10-whatweb-dvwa.png)

![whatweb against Juice Shop](images/p3-11-whatweb-juiceshop.png)

- **Finding:** WhatWeb identifies DVWA as `Apache/2.4.25 (Debian)` on Debian Linux, running **PHP**, with a password field and the title `Login :: Damn Vulnerable Web Application (DVWA) v1.10 *Development*`. Juice Shop is identified as an `HTML5` app using `Script[module]` (ES modules), title `OWASP Juice Shop`, with the uncommon headers flagged (`x-recruiting`, `permissions-policy`, etc.).
- **Source:** WhatWeb fingerprinting against each target.
- **Timestamp:** run immediately after Activity 5, ~22:13 (-0500).
- **Interpretation:** WhatWeb confirms the stack from a second, independent tool — DVWA is a classic PHP/Apache application, Juice Shop is a modern JavaScript single-page app. Using a different tool to corroborate the Nmap findings raises my overall confidence that the fingerprint is correct and not a single-tool artefact.
- **Confidence:** **High** — consistent with both the Nmap and curl results.

### Activity 7 — HTTP Enumeration & robots.txt

**Command:**
```bash
nmap -p80 --script http-enum,http-title 172.17.0.2
curl http://172.17.0.2/robots.txt
```

![nmap http-enum against DVWA](images/p3-12-http-enum-dvwa.png)

![robots.txt contents](images/p3-13-robots-dvwa.png)

- **Finding:** The `http-enum` script discovered several interesting paths on DVWA: `/login.php` (possible admin folder), `/robots.txt`, `/.gitignore` (revision control file), and three directories with listing enabled — `/config/`, `/docs/`, and `/external/`. The `robots.txt` itself contains `User-agent: *` and `Disallow: /`.
- **Source:** Nmap 7.98 `http-enum` NSE script, plus a direct `curl` of `robots.txt`.
- **Timestamp:** 2026-12-04 22:14 (-0500).
- **Interpretation:** The exposed `/config/` directory with directory listing is the most concerning item — in a real engagement that is where database credentials often sit. The visible `.gitignore` hints that the app was deployed straight from a git repository, which sometimes leaves a `.git` folder behind as well. The `Disallow: /` in robots.txt is meant to hide everything from crawlers, but as this scan shows, it does nothing to stop an active enumeration — it actually points a tester at paths worth checking.
- **Confidence:** **High** — the directories were returned directly by the server and the robots.txt content is shown in full.

### Activity 8 — Manual Browser Inspection

**Method:** Open each target directly in Firefox and confirm by sight what the automated scans reported.

```
http://172.17.0.2        (DVWA)
http://172.17.0.3:3000   (OWASP Juice Shop)
```

![DVWA login page in the browser](images/p3-14-browser-dvwa.png)

![OWASP Juice Shop homepage in the browser](images/p3-15-browser-juiceshop.png)

![DVWA robots.txt viewed in the browser](images/p3-16-browser-robots.png)

- **Finding:** DVWA loads straight to `login.php` with the DVWA branding and a username/password form, and the address bar shows the connection as "Not Secure" (plain HTTP). Juice Shop loads its single-page storefront at `172.17.0.3:3000/#/` with a welcome banner that openly states it is an intentionally vulnerable OWASP training application, plus a product catalogue and a "fruit cookies" tracking notice. Browsing to `172.17.0.2/robots.txt` directly shows `User-agent: *` and `Disallow: /`, confirming the same content the command line returned in Activity 7.
- **Source:** Manual browsing in Firefox on the Kali host.
- **Timestamp:** 2026-12-04 ~22:21–22:22 (-0500).
- **Interpretation:** This visually confirms the earlier scans from a user's perspective rather than a tool's. DVWA's immediate redirect to the login form matches the `302 → login.php` seen in Activity 5, and the "Not Secure" indicator confirms there is no TLS. Juice Shop's URL using a `#/` route confirms the Activity 6 finding that it is a client-side single-page application. Loading the apps by hand also proves the targets are genuinely live and serving content, not just answering port probes.
- **Confidence:** **High** — direct visual evidence, consistent with every automated result above.

## 6. Summary of Findings

| # | Activity | Tool | DVWA (172.17.0.2) | Juice Shop (172.17.0.3) |
|---|---|---|---|---|
| 1 | Host discovery | `nmap -sn` | Alive | Alive |
| 2 | Service/version | `nmap -sV` | Apache 2.4.25 / port 80 | Node.js app / port 3000 |
| 3 | Default scripts | `nmap -sC -sV` | DVWA v1.10, PHPSESSID no httponly | Security headers present |
| 4 | Full port scan | `nmap -p-` | Only 80 open | Only 3000 open |
| 5 | Banner grab | `curl -I` | Leaks Server header, security=low | Hides Server header |
| 6 | Web fingerprint | `whatweb` | PHP / Apache / Debian | HTML5 / JS modules |
| 7 | HTTP enum | `nmap http-enum` | /config/, /docs/, /external/, .gitignore exposed | — |
| 8 | Manual browser | Firefox | Login page, plain HTTP ("Not Secure") | SPA storefront at `#/` route |

**Overall:** DVWA presents the larger footprint of the two. It leaks its server version, runs an outdated Apache, sets a session cookie without `httponly`, and exposes several directories including a config folder. Juice Shop keeps a tighter HTTP configuration (no server banner, proper security headers), so its risk sits in the application layer rather than in what footprinting reveals.

## 7. Limitations

- **Version gap on Juice Shop.** Nmap could not return an exact version number for the Node.js service, so Activity 2's version finding for Juice Shop is confirmed by banner only, not by a precise release string.
- **Clock offset.** The VirtualBox guest displays time in the `-0500` offset, which is one day and several hours behind real Malaysia time (UTC+8). I have kept the timestamps exactly as the tools printed them and noted the real local time rather than silently editing them, so the evidence stays consistent.
- **No OS fingerprinting.** Because the targets are Docker containers sharing the host kernel, an OS scan (`-O`) would only reflect the host's Linux kernel, not a separate target OS, so I left it out to avoid a misleading result.
- **Footprinting only.** This lab stops at active footprinting. No exploitation, brute-forcing, or payload delivery was performed — the exposed paths and cookie issues are reported as observations, not attacks.

## 8. References

1. Nmap Project — *Nmap Reference Guide*. https://nmap.org/book/man.html
2. OWASP — *Juice Shop Project*. https://owasp.org/www-project-juice-shop/
3. DVWA — *Damn Vulnerable Web Application*. https://github.com/digininja/DVWA
4. OWASP — *Web Security Testing Guide: Fingerprint Web Server (WSTG-INFO-02)*. https://owasp.org/www-project-web-security-testing-guide/
5. WhatWeb — *Next Generation Web Scanner*. https://github.com/urbanadventurer/WhatWeb
6. Docker — *Container Networking (bridge)*. https://docs.docker.com/network/
