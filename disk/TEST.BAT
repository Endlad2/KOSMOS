@ECHO OFF
REM A demonstration of the batch interpreter.
ECHO Batch interpreter test
ECHO.
IF EXIST C:\README.TXT ECHO README.TXT is present
IF NOT EXIST C:\NOPE.TXT ECHO NOPE.TXT is absent
ECHO Counting to three:
ECHO one
GOTO skip
ECHO this line must not appear
:skip
ECHO three
CALL INNER.BAT
ECHO Back in TEST.BAT
