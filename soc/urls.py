from soc.ingest import views as ingest_views
from django.urls import path

from soc import account, auth, views as v

urlpatterns = [
    path("login/", auth.login_view, name="login"),
    path("logout/", auth.logout_view, name="logout"),
    path("no-access/", auth.no_access, name="no_access"),
    path("login/verify/", auth.login_verify, name="login_verify"),
    path("login/forgot/", auth.forgot_view, name="forgot"),
    path("account/", account.account, name="account"),
    path("", v.dashboard, name="dashboard"),
    path("flow/", v.flow, name="flow"),
    path("events/", v.events, name="events"),
    path("engine/", v.engine, name="engine"),
    path("alerts/", v.alerts, name="alerts"),
    path("cases/", v.cases, name="cases"),
    path("resp/", v.resp, name="resp"),
    path("verify/", v.verify, name="verify"),
    path("threat/", v.threat, name="threat"),
    path("iam/", v.iam, name="iam"),
    path("fw/", v.fw, name="fw"),
    path("dlp/", v.dlp, name="dlp"),
    path("siem/", v.siem, name="siem"),
    path("vuln/", v.vuln, name="vuln"),
    path("intel/", v.intel, name="intel"),
    path("risk/", v.risk, name="risk"),
    path("mitre/", v.mitre, name="mitre"),
    path("std/<int:i>/", v.std, name="std"),
    path("ir/", v.ir, name="ir"),
    path("audit/", v.audit, name="audit"),
    path("audit/export/", v.audit_export, name="audit_export"),
    path("audit/notifications/", v.notifications_log, name="notifications_log"),
    path("api/act/", v.act, name="act"),
    path("api/tick/", v.tick, name="tick"),
    path("api/ingest/", ingest_views.receive, name="ingest"),
    path("partials/notifications/", v.notifications, name="notifications"),
]
