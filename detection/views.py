import logging

from django.shortcuts import get_object_or_404
from rest_framework.views import APIView
from rest_framework.generics import ListAPIView, RetrieveAPIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from rest_framework import status, generics
from django.http import HttpResponse 

from ai_engine.services.cyberengine_client import (
    ENGINE_REFUSED,
    ENGINE_UNREACHABLE,
    ENGINE_UNREADABLE,
    CyberEngineClient,
    EngineError,
)
from safety.degraded import AUDIT_INCOMPLETE

from . import log_upload
from .models import ThreatDetection, CVEClassifyResult
from .serializers import (
    ThreatDetectionScanSerializer,
    ThreatDetectionUploadSerializer,
    CVEClassifyInputSerializer,
    CVEClassifyResultSerializer,
    ThreatDetectionSerializer
)

from .utils import generate_cve_pdf 

logger = logging.getLogger(__name__)

#: What a caller is told when the engine gave no answer to analyse with, by the kind of
#: failure (``cyberengine_client.ENGINE_FAILURE_KINDS``). Ours, never the engine's.
_ENGINE_FAILED = {
    ENGINE_UNREACHABLE: (
        "The engine did not answer, so nothing was established and nothing is recorded. "
        "Check that the engine is running, then send this again."
    ),
    ENGINE_REFUSED: (
        "The engine refused this request, so nothing was established and nothing is recorded. "
        "The engine's own log says why."
    ),
    ENGINE_UNREADABLE: (
        "The engine answered with something this service could not read, so nothing was "
        "established and nothing is recorded. The engine's own log says what it sent."
    ),
}
_ENGINE_FAILED_OTHERWISE = (
    "The engine did not complete this analysis, so nothing was established and nothing is recorded."
)


def _engine_failed(exc):
    """The 502 for an analysis the engine could not answer: the KIND of failure and the
    engine's HTTP status, in this service's words.

    ``str(exc)`` is not in it. That message carries the engine's host and port, and up to
    500 characters of the body it answered with, for any signed-in caller to read. Nor is it
    logged: a validation refusal quotes the submitted text back."""
    logger.warning(
        "the engine gave no analysis: %s (engine status %s, %s)",
        exc.kind, exc.status, type(exc.__cause__ or exc).__name__,
    )
    return Response(
        {
            "error": _ENGINE_FAILED.get(exc.kind, _ENGINE_FAILED_OTHERWISE),
            "kind": exc.kind,
            "engine_status": exc.status,
        },
        status=status.HTTP_502_BAD_GATEWAY,
    )


def _unread_verdict(engine_response):
    """A 502 when the defender's answer is not its contract (``{"alerts": [...]}``,
    tests/test_engine_contract.py), else None.

    ``detected`` was ``bool(engine_response.get("alerts"))``, so an answer with no
    ``alerts`` -- ``{}``, an error object a proxy answered 200 with, ``alerts: null``
    -- was recorded and served as "nothing detected": an engine answering garbage
    read as a clean verdict. A verdict nothing established is audit incomplete
    (G14; the owner's decision 13), and nothing is recorded as clean."""
    alerts = engine_response.get("alerts") if isinstance(engine_response, dict) else None
    if isinstance(alerts, list):
        return None
    return Response(
        {
            "error": (
                "The engine's answer carried no alerts list, so nothing was established about "
                "this log: it is not recorded, and it is not clean."
            ),
            "status": AUDIT_INCOMPLETE,
        },
        status=status.HTTP_502_BAD_GATEWAY,
    )


# =========================================================
# DEFENDER (BLUE TEAM)
# =========================================================

class DefenderTextScanAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        # A body that declares itself over the bound is refused before request.data
        # parses it; a text over the cap, in characters or in UTF-8 bytes, is refused 413
        # (detection/log_upload.py).
        log_upload.check_declared_length(request, log_upload.LOG_TEXT_MAX_REQUEST_BYTES)
        serializer = ThreatDetectionScanSerializer(data=request.data)
        if not serializer.is_valid():
            log_upload.refuse_invalid_text(serializer.errors)

        content = log_upload.check_log_text(serializer.validated_data["content"])
        client = CyberEngineClient.from_settings()

        try:
            engine_response = client.defend_log_text(content)
        except EngineError as e:
            return _engine_failed(e)
        unread = _unread_verdict(engine_response)
        if unread is not None:
            return unread

        detection = ThreatDetection.objects.create(
            file_name="text_input",
            detected=bool(engine_response.get("alerts")),
            engine_response=engine_response,
            owner=request.user,
        )

        return Response(
            {
                "id": detection.id,
                "detected": detection.detected,
                "engine_response": detection.engine_response,
            },
            status=status.HTTP_201_CREATED,
        )


class DefenderFileScanAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        # A body that declares itself over the cap is refused before request.data
        # parses it, and a file is read only within the cap (detection/log_upload.py).
        log_upload.check_declared_length(request)
        serializer = ThreatDetectionUploadSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        uploaded_file = serializer.validated_data["uploaded_file"]
        content = log_upload.read_log_text(uploaded_file)

        client = CyberEngineClient.from_settings()

        try:
            engine_response = client.defend_log_text(content)
        except EngineError as e:
            return _engine_failed(e)
        unread = _unread_verdict(engine_response)
        if unread is not None:
            return unread

        detection = ThreatDetection.objects.create(
            file_name=uploaded_file.name,
            detected=bool(engine_response.get("alerts")),
            engine_response=engine_response,
            owner=request.user,
        )

        return Response(
            {
                "id": detection.id,
                "detected": detection.detected,
                "engine_response": detection.engine_response,
            },
            status=status.HTTP_201_CREATED,
        )


def _own_scans(user):
    """The stored scans ``user`` may read: the ones they submitted, and for an admin
    also the ones stored before scans had an owner. Another user's scan is not in it,
    so the detail reads it as not found (404) and does not disclose that it exists.

    "Admin" is this API's own word for it (``CustomUser.is_admin``: the admin role or a
    superuser), not ``is_staff``, which only opens the admin site. An analyst is not
    one: nobody can say whose log text an ownerless scan holds."""
    return _owned_by(ThreatDetection, user)


def _own_classifications(user):
    """The stored CVE classifications ``user`` may read, by the same rule as
    :func:`_own_scans`: their own, and for an admin also the ones stored before
    classifications had an owner. Every route that reads one by id reads it from here."""
    return _owned_by(CVEClassifyResult, user)


def _owned_by(model, user):
    rows = model.objects.filter(owner=user)
    if getattr(user, "is_admin", False):
        rows = rows | model.objects.filter(owner__isnull=True)
    return rows


class DefenderListAPIView(generics.ListAPIView):
    serializer_class = ThreatDetectionSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return _own_scans(self.request.user)


class DefenderDetailAPIView(generics.RetrieveAPIView):
    serializer_class = ThreatDetectionSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return _own_scans(self.request.user)


# =========================================================
# CVE CLASSIFICATION (ENGINE-BACKED)
# =========================================================

class CVEClassifyAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = CVEClassifyInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        text = serializer.validated_data["text"]
        client = CyberEngineClient.from_settings()

        try:
            engine_response = client.classify_cve(text)
        except EngineError as e:
            return _engine_failed(e)

        result = CVEClassifyResult.objects.create(
            input_text=text,
            engine_response=engine_response,
            owner=request.user,
        )

        return Response(
            CVEClassifyResultSerializer(result).data,
            status=status.HTTP_201_CREATED,
        )


class CVEClassifyListAPIView(ListAPIView):
    serializer_class = CVEClassifyResultSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return _own_classifications(self.request.user)


class CVEClassifyDetailAPIView(RetrieveAPIView):
    serializer_class = CVEClassifyResultSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return _own_classifications(self.request.user)


class CVEPDFAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        # An id that does not exist raised DoesNotExist and became a 500. Another
        # user's classification reads as not found too.
        cve = get_object_or_404(_own_classifications(request.user), pk=pk)
        filename, pdf_bytes = generate_cve_pdf(cve)

        response = HttpResponse(
               pdf_bytes,
               content_type="application/pdf",
)
        # Named from the classification's id, never from the text it classified.
        from assurance.inert_export import disposition

        response["Content-Disposition"] = disposition(filename.removesuffix(".pdf"), "pdf")
        return response



class CVEEmailAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, pk):
        """
        Email a CVE classification.

        The success path of this method was empty, so it returned None and
        Django raised on every well-formed request. It is not implemented, and
        now says so instead of failing as a server error.

        A classification the caller may not read is not found (404), before
        anything else is said about the request.
        """
        get_object_or_404(_own_classifications(request.user), pk=pk)
        recipient = request.data.get("recipient_email")
        if not recipient:
            return Response(
                {"error": "recipient_email is required"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        return Response(
            {"error": "Emailing a CVE classification is not implemented yet."},
            status=status.HTTP_501_NOT_IMPLEMENTED,
        )

        


   




