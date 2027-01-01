# Pending stream retirement

M03b NET-001 NET-002 NET-003 RES-001. A stream source could previously be waiting outside the owner before attachment. Acquire now rechecks the primary, reserves the build slot and provides an epoch-bounded context. A canceled request, replacement, expiration or retirement closes late results. A stalled cold source saw immediate suspension without learning the selected guard. Wrong guards and concurrent requests never reached the source.

Bootstrap 20270101T022449.878497Z passed socket control, race checks, compile and external consumer. Coverage 5739/5849 including fixtures (98.12%) and 5359/5442 library (98.47%). Consumer 7,389,149 bytes, empty 1,821,735. Two more race repetitions and Go 1.24 suite passed. The acquisition branches were covered. Existing owner misses concern successful builds racing retirement and initial selection without a primary.

Sources are private, context-aware and isolated. Cancellation cannot force a callback that ignores its context to return. No public callback, socket or exit role was added.
