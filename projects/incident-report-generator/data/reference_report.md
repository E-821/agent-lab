# Incident Report

## Executive Summary

SQL injection against the DVWA sqli page from 172.18.0.1 using sqlmap.

## Timeline

| Time | Event |
|---|---|
| 02:11:48 | Quote probe returns HTTP 500 |
| 02:12:03 | UNION SELECT dumps users table |

## Affected Assets

- web: /dvwa/vulnerabilities/sqli/
- service: dvwa mysql

## Indicators of Compromise

- Source IP: 172.18.0.1
- SQL injection: UNION SELECT

## Root Cause

Unsanitised id parameter concatenated into SQL.

## Impact

User credential hashes exposed.

## Remediation Steps

1. Parameterized queries.
