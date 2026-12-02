"""APM - what a WebLogic / Oracle error means and what to do about it (v9.8.0).

explain(text)  finds the known causes in a piece of text (a server-log line, the output of a failed start,
               a REST answer) and returns, most specific first:
                   [{code, title, cause, fix: [steps], area}]
               `area`: startup | security | network | memory | database | deployment | threads | storage |
               nodemanager | forms | reports | config.

The catalogue is written from the published meaning of the codes (WebLogic BEA-, Oracle ORA-, Forms FRM-,
Reports REP-) and the Java exception names. It is a first reading for the operator, not a diagnosis: the
exact line RADIS found is always shown next to it. A text that matches nothing returns [].
"""
from __future__ import annotations

import re
from typing import Optional

_NM = ("Check that Node Manager runs on the server's machine (Windows: the service 'Oracle WebLogic NodeManager', "
       "Linux: startNodeManager.sh) and that its port (default 5556) is reachable from the Administration Server.")

# (pattern, code shown, area, title, cause, [fix steps])
_RULES: list[tuple] = [
    # ---- start-up / security ----
    (r"BEA-090402", "BEA-090402", "security", "Boot identity not valid",
     "The user name or password the server starts with (boot.properties) is not accepted by the security realm - "
     "usually after the administrator password was changed, or boot.properties was copied from another domain.",
     ["Open <domain>/servers/<server>/security/boot.properties and write username=<admin user> and password=<password> in plain "
      "text; the server encrypts the file again at its next start.",
      "If the server is started by Node Manager, delete <domain>/servers/<server>/data/nodemanager/boot.properties as well, "
      "then start it from the Administration Console / RADIS so a fresh one is written.",
      "Start the server again."]),
    (r"BEA-090403", "BEA-090403", "security", "Authentication of the boot user was denied",
     "The realm refused the boot user: the password is wrong, the user is locked out, or the user is not an Administrator.",
     ["Check the user and password in boot.properties (see BEA-090402).",
      "If the user is locked, wait for the lockout time (30 minutes by default) or unlock it in the Administration Console: "
      "Domain -> Security -> Unlock User."]),
    (r"BEA-090870", "BEA-090870", "security", "The security realm failed to load",
     "The server could not start its security realm - most often the embedded LDAP files are damaged, or the database "
     "behind the RDBMS security store / OPSS (the *_OPSS schema) cannot be reached or its password expired.",
     ["Read the 'Caused by' lines below it: an ORA- code means the OPSS / security-store schema (unlock the schema user or "
      "renew its password, then update it in the data source).",
      "If it names the embedded LDAP: stop the server, rename <domain>/servers/<server>/data/ldap to ldap.old and start again "
      "(a managed server copies it from the Administration Server)."]),
    (r"BEA-141281|unable to get file lock", "BEA-141281", "startup", "The server cannot lock its files",
     "Another process still holds <server>.lok or the embedded LDAP lock: the previous instance of this server did not end, "
     "or a second start was tried while the first is running.",
     ["Look for a remaining java process of this server (Windows: Task Manager / `wmic process where \"name='java.exe'\" get "
      "processid,commandline`; Linux: `ps -ef | grep weblogic.Name=<server>`) and end it.",
      "If no process is left, delete <domain>/servers/<server>/tmp/<server>.lok and "
      "<domain>/servers/<server>/data/ldap/ldapfiles/EmbeddedLDAP.lok, then start the server."]),
    (r"BEA-002606|Address already in use|BindException", "BEA-002606", "network", "The listen port is already in use",
     "The server could not open its listen address and port: another process (often an old instance of the same server) "
     "already listens there, or the listen address does not belong to this machine.",
     ["Find the process on the port (Windows: `netstat -ano | findstr :<port>`, Linux: `ss -ltnp | grep :<port>`) and stop it.",
      "If the listen address was changed or the machine got another IP address, correct it under Servers -> <server> -> "
      "Configuration -> General -> Listen Address."]),
    (r"BEA-000386", "BEA-000386", "startup", "A server subsystem failed during start",
     "One of the server's services could not start; the text after 'Reason:' and the 'Caused by' lines name the real cause "
     "(a deployment, a data source, the security realm, a persistent store).",
     ["Read the 'Reason:' and the last 'Caused by' of this entry - RADIS shows what it recognises in them below.",
      "Correct that cause, then start the server again."]),
    (r"BEA-000362", "BEA-000362", "startup", "The server failed",
     "The server stopped its start with a fatal error; 'Reason:' names it.",
     ["Read the 'Reason:' text and the lines just before it in <server>.out / <server>.log."]),
    (r"BEA-000383", "BEA-000383", "startup", "A critical service failed - the server shuts itself down",
     "A service the server cannot run without failed (the lines before it say which).",
     ["Open the lines before this one in the server log; fix the service named there and start the server."]),
    (r"BEA-141151|The Administration Server could not be reached", "BEA-141151", "network", "The Administration Server could not be reached",
     "The managed server started without contact to the Administration Server (Managed Server Independence mode) - "
     "the Administration Server is down or its address in the start command is wrong.",
     ["Start the Administration Server, or correct the admin URL the managed server is started with (-Dweblogic.management.server).",
      "The managed server keeps running with its last copy of the configuration; changes are not received until contact is back."]),
    # ---- memory ----
    (r"OutOfMemoryError: Java heap space|BEA-310003", "OutOfMemoryError", "memory", "The Java heap is full",
     "The server needs more heap than -Xmx allows, or an application keeps objects it should release (a leak).",
     ["Raise the heap of this server: Servers -> <server> -> Server Start -> Arguments (-Xms / -Xmx), or USER_MEM_ARGS in "
      "setUserOverrides / setDomainEnv; restart the server.",
      "If it comes back after days of running, take a heap dump (-XX:+HeapDumpOnOutOfMemoryError) and look for the growing class."]),
    (r"OutOfMemoryError: Metaspace|OutOfMemoryError: PermGen", "OutOfMemoryError", "memory", "Class memory (Metaspace / PermGen) is full",
     "Too many classes are loaded - typically after repeated redeployments without a restart.",
     ["Raise -XX:MaxMetaspaceSize (Java 8+) or -XX:MaxPermSize (Java 7) in the server's start arguments and restart it."]),
    (r"OutOfMemoryError: GC overhead limit exceeded", "OutOfMemoryError", "memory", "The JVM spends nearly all its time in garbage collection",
     "The heap is almost full all the time; see 'The Java heap is full'.",
     ["Raise -Xmx or reduce the load; a heap dump shows what fills it."]),
    (r"unable to create (new )?native thread", "OutOfMemoryError", "memory", "The operating system refused a new thread",
     "The process reached the limit of threads / processes of its user, or the machine is out of memory for thread stacks.",
     ["Linux: raise `ulimit -u` (nproc) for the WebLogic user; Windows: check free memory and the number of threads of java.exe.",
      "Look for stuck threads piling up (BEA-000337) - they are the usual reason for the growth."]),
    (r"Too many open files", "EMFILE", "storage", "The process ran out of file handles",
     "The limit of open files of the WebLogic user is reached.",
     ["Raise `ulimit -n` (nofile) for the WebLogic user to 65536 and restart the server."]),
    (r"No space left on device|There is not enough space on the disk", "ENOSPC", "storage", "The disk is full",
     "The server could not write (log, store, tmp or deployment staging).",
     ["Free space on the drive of the domain: old logs under <domain>/servers/*/logs, heap dumps (*.hprof), tmp and stage folders."]),
    # ---- threads ----
    (r"BEA-000337|\[STUCK\]", "BEA-000337", "threads", "A request has been running longer than the stuck-thread time",
     "A thread works on one request for more than Stuck Thread Max Time (600 s by default). The stack trace in the entry "
     "shows where it waits - usually a slow SQL statement, a lock in the database, or a remote call that does not answer.",
     ["Read the first lines of the stack trace in this entry: oracle.jdbc... = waiting for the database (look at the DB "
      "page for the running statement / a blocking session); java.net.SocketInputStream = waiting for another system.",
      "If many threads are stuck, the server stops answering: fix the cause, then restart the server in a quiet moment."]),
    (r"BEA-000394|deadlock detected", "BEA-000394", "threads", "Java threads block each other (deadlock)",
     "Two or more threads wait for locks the others hold; they never continue.",
     ["Only a restart of the server frees them. Keep the thread dump of the log entry for the application's developer."]),
    # ---- data sources / database ----
    (r"BEA-001129|BEA-001112|BEA-001156", "BEA-001129", "database", "A JDBC data source cannot get a working connection",
     "Creating or testing a database connection failed; the ORA- / SQL error in the same entry is the reason.",
     ["Read the ORA- code in this entry (explained below when RADIS knows it).",
      "Test the data source: Services -> Data Sources -> <name> -> Monitoring -> Testing."]),
    (r"ORA-01017", "ORA-01017", "database", "Wrong database user name or password",
     "The password stored in the data source (or typed by the user) is not the database's.",
     ["Update the password in Services -> Data Sources -> <name> -> Connection Pool, or reset the database user's password."]),
    (r"ORA-28000", "ORA-28000", "database", "The database account is locked",
     "Too many wrong passwords locked the account (often one data source still using an old password).",
     ["As a DBA: ALTER USER <user> ACCOUNT UNLOCK; then correct the password in every data source that uses the account."]),
    (r"ORA-28001|ORA-28002", "ORA-28001", "database", "The database password has expired",
     "The account's profile limits the password lifetime.",
     ["As a DBA: ALTER USER <user> IDENTIFIED BY <new password>; update the data sources. For schema accounts consider a "
      "profile with PASSWORD_LIFE_TIME UNLIMITED."]),
    (r"ORA-12541", "ORA-12541", "database", "No database listener",
     "Nothing listens on the host and port of the connect string: the listener is stopped or the port is wrong.",
     ["On the database machine: `lsnrctl status`, start it with `lsnrctl start`; check host and port of the data source URL."]),
    (r"ORA-12514|ORA-12505", "ORA-12514", "database", "The listener does not know the service / SID",
     "The database is not started (or not registered with the listener yet), or the service name in the URL is wrong.",
     ["Check `lsnrctl services`; start the database; compare the service name in the data source URL."]),
    (r"ORA-12170|ORA-12535|The Network Adapter could not establish the connection|IO Error: .*timed out", "ORA-12170", "network",
     "The database cannot be reached over the network",
     "The connection attempt got no answer: a firewall, a wrong host, or the database machine is down.",
     ["From the WebLogic machine test the port: PowerShell `Test-NetConnection <db host> -Port 1521`, Linux `nc -vz <db host> 1521`."]),
    (r"ORA-00020|ORA-12516|ORA-12519|ORA-12520", "ORA-00020", "database", "The database has no free process / session",
     "The PROCESSES / SESSIONS limit of the database is reached.",
     ["Look for sessions that should not be there (DB page -> Sessions); lower the data sources' Maximum Capacity or raise "
      "PROCESSES (needs a database restart)."]),
    (r"ORA-0165[2-5]|ORA-01688|ORA-30036", "ORA-01653", "storage", "A tablespace is full",
     "The database could not extend a table, index or undo segment.",
     ["Add space: ALTER DATABASE DATAFILE '<file>' RESIZE ... or ALTER TABLESPACE <name> ADD DATAFILE ...; the tablespace "
      "is named in the message."]),
    (r"ORA-00060", "ORA-00060", "database", "Deadlock between database sessions",
     "Two sessions waited for each other's row locks; Oracle rolled one statement back.",
     ["The application has to retry the transaction; the trace file named in the alert log shows both statements."]),
    (r"ORA-01555", "ORA-01555", "database", "Snapshot too old",
     "A long query needed undo data that was already overwritten.",
     ["Raise UNDO_RETENTION / the undo tablespace, or make the query faster / run it when fewer changes happen."]),
    (r"ORA-04031", "ORA-04031", "memory", "The database shared pool is out of memory",
     "The SGA cannot allocate memory for the statement.",
     ["A DBA should check the shared pool size (SGA_TARGET / SHARED_POOL_SIZE) and statements without bind variables."]),
    (r"ORA-03113|ORA-03114|ORA-03135|Connection reset|Closed Connection|No more data to read from socket", "ORA-03113", "network",
     "The database connection was cut",
     "The session ended under the application: the database restarted, a firewall closed an idle connection, or the "
     "server process of the session died.",
     ["Switch on Test Connections On Reserve for the data source so dead connections are replaced.",
      "If it repeats at the same idle time, a firewall closes idle connections: set Inactive Connection Timeout / "
      "SQLNET.EXPIRE_TIME."]),
    # ---- deployments ----
    (r"BEA-149205", "BEA-149205", "deployment", "An application failed to initialise",
     "The deployment could not be prepared; the exception in the entry names the reason (a missing library, a class "
     "that is not found, a descriptor error, a data source that is not there).",
     ["Read the exception of this entry; correct the application or deploy the library it refers to; start the application "
      "again under Deployments -> Control."]),
    (r"BEA-149231", "BEA-149231", "deployment", "An application could not be activated",
     "The application was prepared but did not start on this server.",
     ["Read the exception of this entry (often a data source or JMS resource that is not targeted to this server)."]),
    (r"BEA-101020|BEA-101017|BEA-101019", "BEA-101020", "deployment", "A servlet threw an exception",
     "The application failed while answering a request; the stack trace is the application's own.",
     ["The first 'at ...' lines that are not weblogic.* / java.* name the application class; hand them to its developer."]),
    (r"ClassNotFoundException|NoClassDefFoundError", "ClassNotFound", "deployment", "A Java class is missing",
     "The class named in the message is not on the class path of the application or the server.",
     ["Deploy the library that holds the class (or add it to the application); check the shared libraries the "
      "application refers to are targeted to this server."]),
    # ---- network / TLS ----
    (r"PKIX path building failed|SSLHandshakeException|unable to find valid certification path", "SSLHandshake", "network",
     "TLS: the other side's certificate is not trusted",
     "The certificate of the remote server (or its issuing CA) is not in the trust store this server uses.",
     ["Import the CA certificate into the trust keystore of the server (Servers -> <server> -> Keystores) with keytool, "
      "then restart the server."]),
    (r"UnknownHostException", "UnknownHost", "network", "A host name cannot be resolved",
     "DNS / the hosts file of this machine does not know the name in the message.",
     ["Check the name; add it to DNS or the hosts file of the WebLogic machine."]),
    # ---- Node Manager / lifecycle ----
    (r"(?i)node ?manager.*(not reachable|could not be reached|connection refused|not running)|Could not connect to NodeManager|"
     r"BEA-300048|BEA-300033", "NodeManager", "nodemanager", "Node Manager cannot be reached",
     "The Administration Server starts and stops managed servers through Node Manager on the server's machine; it "
     "did not answer.",
     [_NM, "Compare the Node Manager type and port under Environment -> Machines -> <machine> -> Node Manager with "
      "<domain>/nodemanager/nodemanager.properties (SecureListener, ListenPort)."]),
    (r"(?i)not (associated|configured) with a machine|no machine", "NoMachine", "nodemanager", "The server has no machine",
     "A server can only be started remotely when it is assigned to a machine with a Node Manager.",
     ["Administration Console: Environment -> Machines -> create / open the machine -> Servers -> add this server "
      "(the server must be stopped to change it)."]),
    (r"(?i)Server failed to start up|Exception while starting server", "StartFailed", "startup", "Node Manager could not start the server",
     "Node Manager ran the start command but the server ended before it reached RUNNING. The real reason is in the "
     "server's own output (<domain>/servers/<server>/logs/<server>.out).",
     ["Read the last error lines of <server>.out - RADIS shows them below when the agent can read the file."]),
    (r"(?i)access not allowed for (subject|user)|is not permitted to|not authorized", "NotAuthorized", "security",
     "This WebLogic user may not do that",
     "Starting and stopping servers needs a user in the group Operators or Administrators; a user in Monitors can only read.",
     ["Enter an administrator for this action (it is not stored), or add the saved user to the group Operators."]),
    # ---- Forms / Reports ----
    (r"FRM-93652", "FRM-93652", "forms", "The Forms runtime process ended unexpectedly",
     "The frmweb process of the user's session died or was ended (a crash, a kill, the session timed out, or the database "
     "session was killed).",
     ["Look in the Forms diagnostic log (<domain>/servers/WLS_FORMS/logs/WLS_FORMS-diagnostic.log) at the same time for the "
      "reason; an ORA-03113 nearby points to the database session."]),
    (r"FRM-92101|FRM-93000", "FRM-92101", "forms", "The Forms server could not start a runtime process",
     "The Forms servlet could not start frmweb for the user: a wrong environment (default.env / formsweb.cfg), no "
     "memory, or the form file is not found.",
     ["Check the environment file of the configuration in formsweb.cfg and that the machine has free memory; the Forms "
      "diagnostic log names the missing file or variable."]),
    (r"FRM-92102|FRM-92100|FRM-92050", "FRM-92102", "forms", "The browser lost contact with the Forms server",
     "A network interruption, a proxy / load balancer timeout, or WLS_FORMS / Oracle HTTP Server restarted.",
     ["Check Oracle HTTP Server and WLS_FORMS were running at that time; raise the proxy timeouts if it happens after a "
      "fixed idle time."]),
    (r"FRM-40735", "FRM-40735", "forms", "A Forms trigger raised an unhandled exception",
     "PL/SQL in the form failed; the ORA- code after it is the reason.",
     ["Read the ORA- code in the same message; it is an application error for the form's developer."]),
    (r"REP-51002|REP-52251|REP-56048", "REP-51002", "reports", "The Reports server did not accept the job",
     "The Reports server named in the request cannot be reached, or the job could not be handed to an engine.",
     ["Check the Reports server / WLS_REPORTS runs (RADIS -> APM -> WebLogic); compare the server name in the "
      "request with rwservlet.properties."]),
    (r"REP-52266|REP-50125|REP-0069\b", "REP-52266", "reports", "The in-process Reports server failed to start",
     "WLS_REPORTS could not start its Reports server (often the engine could not start or a font / display setting).",
     ["Read <domain>/servers/WLS_REPORTS/logs/WLS_REPORTS-diagnostic.log for the first error after the server start."]),
    # ---- generic, last ----
    (r"Connection refused", "ConnRefused", "network", "The other side refused the connection",
     "Nothing listens on the address and port that was called - the target service is stopped.",
     ["The message names the address; start the service there or correct the address."]),
]

_COMPILED = [(re.compile(p), code, area, title, cause, fix) for p, code, area, title, cause, fix in _RULES]
_WRAPPERS = {"BEA-000386", "BEA-000362", "BEA-000383", "BEA-149205", "BEA-149231", "BEA-001129", "StartFailed", "BEA-101020"}
_CAUSED = re.compile(r"Caused by: ([^\r\n]{3,400})")
_REASON = re.compile(r"Reason: ([^\r\n>]{3,400})")


def explain(text: Optional[str], limit: int = 4) -> list[dict]:
    t = str(text or "")
    if not t.strip():
        return []
    out, seen = [], set()
    for rx, code, area, title, cause, fix in _COMPILED:
        if title in seen or not rx.search(t):
            continue
        seen.add(title)
        out.append({"code": code, "area": area, "title": title, "cause": cause, "fix": list(fix)})
    out.sort(key=lambda e: e["code"] in _WRAPPERS)                # the cause before the entry that only wraps it
    return out[:limit]


def root_cause(text: Optional[str]) -> Optional[str]:
    """The innermost 'Caused by:' (or the 'Reason:') of a log entry - the exact error under the wrappers."""
    t = str(text or "")
    caused = _CAUSED.findall(t)
    if caused:
        return caused[-1].strip()
    m = _REASON.search(t)
    return m.group(1).strip() if m else None


def diagnose(text: Optional[str]) -> dict:
    """{exact, explanations}: what a console shows under an error."""
    return {"exact": root_cause(text), "explanations": explain(text)}
