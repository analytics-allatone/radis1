"""APM console → agent commands (v9.1), registered in utils/commands.py:

    db_kill_session   end / cancel one database session with the inspector's credential (db_kill.py)
    apm_configure     one-click APM setup: preview / apply (backup + test + optional reload) / rollback
                      (apm_configure.py)
    apm_workflow      v9.4: the processes of an application, their connections (same-host peers
                      resolved through the 4-tuple) and the client sessions of the databases they
                      reach (apm_workflow.py)
    wls_control       v9.8.0: state of the servers of a WebLogic domain; start / stop / restart one
                      of them through the Administration Server (apm_wls_control.py)
"""
from utils.commands import register
from collectors.db_kill import db_kill_session
from collectors.apm_configure import apm_configure
from collectors.apm_workflow import apm_workflow
from collectors.apm_wls_control import wls_control

register("db_kill_session", db_kill_session)
register("apm_configure", apm_configure)
register("apm_workflow", apm_workflow)
register("wls_control", wls_control)
