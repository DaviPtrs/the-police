{{- define "the-police.labels" -}}
{{ include "the-police.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{- define "the-police.selectorLabels" -}}
app.kubernetes.io/name: the-police
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
