# VHS Tape Script for Falcon ToolKit v4.0.0
# Generates assets/demo.gif

Output assets/demo.gif

Set Shell "bash"
Set FontSize 15
Set FontFamily "JetBrains Mono"
Set Width 1200
Set Height 700
Set Theme "Catppuccin Mocha"
Set Padding 20
Set WindowBar Colorful
Set Framerate 30

# 1. Pre-flight system diagnostics
Type "go run . doctor"
Sleep 400ms
Enter
Sleep 2s

# 2. Create and activate an isolated workspace
Type "go run . ws create plant-demo"
Sleep 300ms
Enter
Sleep 1s

Type "go run . ws use plant-demo"
Sleep 300ms
Enter
Sleep 1s

# 3. Configure hard Scope Guard boundaries and register targets
Type "go run . scope include 10.10.0.0/16"
Sleep 300ms
Enter
Sleep 800ms

Type "go run . target add 10.10.1.50 historian-jump01 jump,historian"
Sleep 300ms
Enter
Sleep 800ms

Type "go run . target add 10.10.10.5 plc-siemens-01 ot,siemens"
Sleep 300ms
Enter
Sleep 800ms

# 4. Run adaptive IT+OT audit in safe zero-socket dry-run mode
Type "go run . run audit --profile adaptive --dry-run"
Sleep 400ms
Enter
Sleep 1.5s

# 5. Save baseline and check behavioral drift
Type "go run . baseline save commission-v1"
Sleep 300ms
Enter
Sleep 800ms

Type "go run . diff commission-v1"
Sleep 300ms
Enter
Sleep 1s

# 6. Simulate compromise blast radius
Type "go run . simulate compromise 10.10.1.50"
Sleep 400ms
Enter
Sleep 1.8s
