"""command_targets.py: which folder a command deletes from and which program it stops, read from its text. What is not certain stays in, so it is reported."""
import pytest

import command_targets as ct

ENV = {"TEMP": r"C:\Users\me\AppData\Local\Temp", "USERPROFILE": r"C:\Users\me", "SECRET": r"C:\Work\Demo"}
FOLDERS = [r"C:\Work\Demo", ENV["TEMP"]]
D = "$d='C:\\Work\\Demo'\n"


def goes(command):
    """Is every delete in it taken as inside?"""
    left = ct.without_deletes(command, FOLDERS, ENV)
    return not ct._DELETE.search(left) and "shutil.rmtree(" not in left


@pytest.mark.parametrize("command", [
    r"Remove-Item C:\Work\Demo\build -Recurse -Force", r"Remove-Item -LiteralPath 'c:/work/demo/a b' -Recurse -Confirm:$false", r"rd /s /q C:\Work\Demo\a", r"Remove-Item C:\Work\Demo\out\* -Recurse", r"rm C:\Work\Demo\a,C:\Work\Demo\b -r -fo",
    D + 'Remove-Item "$d\\build" -Recurse', D + "Remove-Item $d\\build -Recurse", D + "Remove-Item \"${d}\\build\" -Recurse", D + "$x = Join-Path $d 'a'; Remove-Item (Join-Path $x \"b\") -Recurse", D + "foreach($n in 1,2){ Remove-Item $d\\x -Recurse }",
    r"Remove-Item $env:TEMP\x -Recurse", "$t = Join-Path ([IO.Path]::GetTempPath()) 'abc'\nRemove-Item $t -Recurse -ErrorAction SilentlyContinue",
    r"Set-Location C:\Work\Demo; Remove-Item build,dist -Recurse", r"cd C:\Work; cd Demo; Remove-Item .\x -Recurse", r"try { cd C:\Work\Demo; Remove-Item x -Recurse } catch {}",
    r"Get-ChildItem C:\Work\Demo\out -Directory -Filter x* | Where-Object { $_.Name -like 'x*' } | Remove-Item -Recurse", r"Get-ChildItem C:\Work\Demo | ForEach-Object { Remove-Item $_.FullName -Recurse }",
    "# who: a | why: it's fine\n" + r"Remove-Item C:\Work\Demo\x -Recurse", r"Remove-Item C:\Work\Demo\x -Recurse # it's old, C:\Other", "Remove-Item C:\\Work\\Demo\\x `\n  -Recurse", D + "# $d is set\nWrite-Output \"a `\" $d\"\nRemove-Item $d\\x -Recurse",
    D + "Write-Output @\"\n$d = 5 'x\n\"@\nRemove-Item $d\\x -Recurse", D + "$n = 'a'; { $n }; Remove-Item \"$d\\$n\" -Recurse", D + "Remove-Item (($d + '')) -Recurse; Remove-Item ((Join-Path $d x)) -Recurse".replace("Remove-Item (($d + '')) -Recurse; ", ""), "$t=\"$env:TEMP\\it''s\"\nRemove-Item $t -Recurse"])
def test_a_delete_inside_the_folders(command):
    assert goes(command)


@pytest.mark.parametrize("command", [
    r"Remove-Item C:\Work\Demo -Recurse", r"Remove-Item C:\Work\Demo\ -Recurse", r"Remove-Item C:\Work\Demo\* -Recurse", r"Remove-Item C:\Work\Demo\..\x -Recurse", r"Remove-Item C:\Work\Demo2\x -Recurse", r"Remove-Item C:\Work\Demo*\x -Recurse",
    r"Remove-Item C:\Work\Demo\a, C:\Other -Recurse", r"Remove-Item C:\Work\Demo\x -Recurse; Remove-Item C:\y -Recurse", r"Remove-Item \\server\Work\Demo\x -Recurse", r"Remove-Item ~\x -Recurse",
    r"Remove-Item C:\Work\Demo\.git -Recurse", r"Remove-Item C:\Work\Demo\a\History -Recurse", r"Remove-Item C:\Work\Demo\_backup\x -Recurse",
    r"Remove-Item build -Recurse", "Set-Location $x; Remove-Item build -Recurse", r"cd C:\Work\Demo; cd ..\..; Remove-Item x -Recurse", r"cd C:\Work\Demo; Pop-Location; Remove-Item x -Recurse", r"if($a){cd C:\Work\Demo}; Remove-Item x -Recurse",
    "$d=Get-It\nRemove-Item $d -Recurse", D + "$d='C:\\'\nRemove-Item $d\\x -Recurse", D + "$d+='x'\nRemove-Item $d\\x -Recurse", D + "Get-X -OutVariable d\nRemove-Item $d\\x -Recurse", "Remove-Item $d\\x -Recurse\n" + D, "if($a){$d='C:\\Work\\Demo'}\nRemove-Item $d\\x -Recurse",
    "# $d = 'C:\\Work\\Demo'\nRemove-Item $d\\x -Recurse", "'$d = 1'\nRemove-Item $d\\x -Recurse", D + "Remove-Item $d.FullName -Recurse", D + "Remove-Item $d[0] -Recurse", D + "Remove-Item \"$d\\$(Get-X)\" -Recurse", D + "Remove-Item $d\\x -Recurse -Unknown y",
    "$env:TEMP='C:\\Other'\nRemove-Item $env:TEMP\\x -Recurse", "[Environment]::SetEnvironmentVariable('TEMP','C:\\')\nRemove-Item $env:TEMP\\x -Recurse", r"Remove-Item $env:SECRET\x -Recurse", r"Remove-Item $env:TEMP\..\x -Recurse",
    r"Get-ChildItem C:\ | Remove-Item -Recurse", "Get-ChildItem $x | Remove-Item -Recurse", "$x | Remove-Item -Recurse", r"Get-Content C:\Work\Demo\list.txt | Remove-Item -Recurse", r"Get-ChildItem C:\Work\Demo | ForEach-Object { Remove-Item $_.Target -Recurse }",
    'powershell -Command "Remove-Item C:\\Work\\Demo\\x -Recurse"', "Remove-Item 'C:\\Work\\Demo\\x -Recurse", "Remove-Item C:\\Work\\Demo\\x `\n ,C:\\Other -Recurse", D + "Remove-Item \"$d\\`$x\" -Recurse", D + "Remove-Item $($d) -Recurse", D + "Remove-Item (Join-Path $d) -Recurse", D + "Remove-Item (Join-Path $d a b) -Recurse",
    "$a=$b\n$b=$a\nRemove-Item $a\\x -Recurse", "$d=$d\nRemove-Item $d\\x -Recurse", "$d='C:\\Work\\Demo' + $x\nRemove-Item $d\\x -Recurse", "Get-ChildItem C:\\Work\\Demo\\* | Remove-Item -Recurse", "Get-ChildItem C:\\Work\\Demo C:\\Other | Remove-Item -Recurse", "Get-ChildItem | Remove-Item -Recurse",
    "Write-Output '$d = C:\\Work\\Demo '\nRemove-Item $d\\x -Recurse", "Write-Output @\"\n$d = 'C:\\Work\\Demo'\n\"@\nRemove-Item $d\\x -Recurse", "Write-Output \"cd C:\\Work\\Demo\"; Remove-Item x -Recurse", "<# $d = 'C:\\Work\\Demo' #>\nRemove-Item $d\\x -Recurse",
    D + "Remove-Item \"$nope$d\\x\" -Recurse", D + "$n = 'a'\nRemove-Item \"$nope\\$n\" -Recurse"])
def test_anything_else_stays_in(command):
    assert not goes(command)


def mirrors(command):
    return not ct._COPY.search(ct.without_deletes(command, FOLDERS, ENV))


@pytest.mark.parametrize("command", [
    r"robocopy C:\Src C:\Work\Demo\copy /MIR", r"robocopy.exe 'C:\S r c' 'C:\Work\Demo\a b' *.py *.md /purge /XD .git node_modules /R:1 | Out-Null", D + '& robocopy $src "$d\\copy" /MIR /NFL > $null', D + "robocopy $src $d\\x /e /mir 2>&1 | Select -Last 3",
    r"robocopy C:\Work\Demo\a $env:TEMP\b /MOVE", r"cd C:\Work\Demo; robocopy a b /MIR", r"robocopy C:\Src C:\Work\Demo\copy /MIR *> $null"])
def test_a_mirror_into_the_folders(command):
    """/MIR deletes in the folder that it copies to, whatever is not in the first one."""
    assert mirrors(command)


@pytest.mark.parametrize("command", [
    r"robocopy C:\Work\Demo\a C:\Other /MIR", r"robocopy C:\Src C:\Work\Demo /MIR", r"robocopy C:\Src\a C:\Work\Demo\a /MOVE", r"robocopy C:\Src\a C:\Work\Demo\a *.py /mov", r"robocopy C:\Src C:\Work\Demo\.git /MIR", r"robocopy a b /MIR", "robocopy C:\\Src $x /MIR",
    r"robocopy C:\Src C:\Work\Demo\a /MIR $more", r"robocopy C:\Src C:\Work\Demo\a @more", r"robocopy C:\Src C:\Work\Demo\a /JOB:mine", r"robocopy /JOB:mine", r"robocopy C:\Src /MIR C:\Work\Demo\a", r"robocopy C:\Src", r"robocopy C:\Work\Demo\a /MIR",
    r"robocopy C:\Src C:\Work\Demo\a /MIR > C:\Other.txt", r"Write-Output 'robocopy C:\Src C:\Work\Demo\a /MIR'", r"robocopy C:\Src C:\Work\Demo\a /MIR; robocopy C:\Src C:\Other /MIR", r"robocopy /MIR C:\Work\Demo\a"])
def test_any_other_mirror_stays_in(command):
    assert not mirrors(command)


def py(*lines):
    return "$c=@'\nimport os, shutil, tempfile\nfrom pathlib import Path\n" + "\n".join(lines) + "\n'@\n"


@pytest.mark.parametrize("command", [
    py("shutil.rmtree('C:/Work/Demo/x')"), py("T = Path(os.environ['TEMP'])", "D = T / 'abc'", "shutil.rmtree(D, ignore_errors=True)"), py("n = 'a'", "shutil.rmtree(Path(r'C:\\Work\\Demo') / f'try_{n}')"), py("b = tempfile.mkdtemp()", "shutil.rmtree(b)"),
    py("with tempfile.TemporaryDirectory() as t:", "    shutil.rmtree(os.path.join(t, 'x'))"), py("a, b = 'C:/Work/Demo/x', 5", "shutil.rmtree(str(a))"), py("shutil.rmtree(Path('C:/Work/Demo/x').resolve())"), py("shutil.rmtree(os.path.join(os.environ.get('TEMP'), 'x'))"), py("shutil.rmtree(Path(tempfile.gettempdir()) / 'x')"), py("shutil.rmtree(os.path.join(os.getenv('TMP') or 1, 'x'))".replace("'TMP') or 1", "'TEMP')"))])
def test_the_same_in_python(command):
    assert goes(command)


@pytest.mark.parametrize("command", [
    py("shutil.rmtree('C:/Other/x')"), py("shutil.rmtree('C:/Work/Demo')"), py("shutil.rmtree('x')"), py("for b in things:", "    shutil.rmtree(b)"), py("p = 'C:/Work/Demo/x'", "p = read()", "shutil.rmtree(p)"), py("def f(p): shutil.rmtree(p)", "p = 'C:/Work/Demo/x'"),
    py("os.environ['TEMP'] = 'C:/'", "shutil.rmtree(os.environ['TEMP'] + '/x')"), py("os.environ['TEMP'] = 'C:/'", "shutil.rmtree(os.path.join(os.environ['TEMP'], 'x'))"), py("shutil.rmtree('C:/Work/Demo/x'", ""), py("shutil.rmtree(tempfile.mkdtemp(dir='C:/'))"),
    py("shutil.rmtree('C:/Work/Demo/x')", "shutil.rmtree('C:/Other')"), py("shutil.rmtree(Path())"), py("shutil.rmtree(f'C:/Work/Demo/{x}')"), py("shutil.rmtree(f'C:/Work/Demo/{5:>3}')"), py("shutil.rmtree(Path('C:/Work/Demo') / x)"), py("shutil.rmtree(os.environ['NOTHING'])"), py("shutil.rmtree(5)"), py("shutil.rmtree()"),
    py("p = 'C:/Work/Demo/x'", "p += y", "shutil.rmtree(p)"), py("p, q = both", "shutil.rmtree(p)"), py("p = p", "shutil.rmtree(p)"), py("shutil.rmtree('C:/Work/Demo/x' + y)"), py("shutil.rmtree(os.path.join('C:/Work/Demo', y))"), py("shutil.rmtree(Path('C:/Work/Demo/x').parent)"), "python -c \"import shutil; shutil.rmtree('C:/Work/Demo/x')\"", "@\"\nshutil.rmtree('C:/Work/Demo/x')\n\"@"])
def test_what_is_not_certain_in_python_stays_in(command):
    assert not goes(command)


def stops(command, programs=("demo-app", "everydayai-shield")):
    return not ct._STOP.search(ct.without_stops(command, programs))


FIND = "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*demo-app*' }"


@pytest.mark.parametrize("command", [
    f"$old = {FIND}\nStop-Process -Id $old.ProcessId -Force", f"$old = @({FIND})\nforeach($p in $old){{ Stop-Process -Id $p.ProcessId }}", f"$old = {FIND}\n$old | Stop-Process -Force", f"$old = {FIND}\n$old | ForEach-Object {{ Stop-Process -Id $_.ProcessId }}",
    f"{FIND} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}", "Stop-Process -Name demo-app -Force", "Stop-Process -Name 'demo-app','everydayai-shield'", "taskkill /IM demo-app.exe /F", "Get-Process demo-app | Stop-Process",
    "$p = Start-Process python app.py -PassThru\nStart-Sleep 5\nStop-Process -Id $p.Id -Force", "$p = [Diagnostics.Process]::Start('python','app.py')\nStop-Process -Id $p.Id",
    "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'demo-app' -and $_.ProcessId -ne $PID } | ForEach-Object { Stop-Process -Id $_.ProcessId }"])
def test_stopping_one_of_the_programs_or_what_it_started_itself(command):
    assert stops(command)


@pytest.mark.parametrize("command", [
    "Stop-Process -Id 123", "Stop-Process 123", "Stop-Process -Id $x", "$old = Get-Process python\nStop-Process -Id $old.Id", "Get-Process | Stop-Process", "Stop-Process -Name demo-app,chrome", "Stop-Process -Name chrome # demo-app", "Stop-Process -Name my-demo-app", "Stop-Process",
    "taskkill /PID 5 /F", "taskkill /IM chrome.exe", "taskkill /F /FI \"IMAGENAME eq demo-app.exe\"", "$old = Get-Process demo-app\n$old = Get-Process\nStop-Process -Id $old.Id", "$p = Start-Process x\nStop-Process -Id $p.Id",
    FIND.replace("-like", "-notlike") + " | ForEach-Object { Stop-Process -Id $_.ProcessId }", f"$a = {FIND}\nStop-Process -Id $a.ProcessId, 5; Stop-Process -Id $b.Id", f"$a = {FIND}\nStop-Process -Id $a.ProcessId,$b.Id", "$a = 'demo-app'\nStop-Process -Id $a"])
def test_any_other_stop_stays_in(command):
    assert not stops(command)


def test_no_text_makes_it_fail():
    import random
    random.seed(5)
    parts = ["Remove-Item ", "Stop-Process ", "$d", "=", "'", '"', "`", "{", "}", "(", ")", "@'\n", "\n'@", "#", "|", ";", "\n", " -Recurse", "C:\\Work\\Demo\\x", "$env:TEMP", "$_", "cd ", "é", "shutil.rmtree(", ",", "robocopy ", " /MIR"]
    for _ in range(3000):
        text = "".join(random.choice(parts) for _ in range(random.randint(1, 14)))
        assert isinstance(ct.without_stops(ct.without_deletes(text, FOLDERS, ENV), ["demo-app"]), str)
