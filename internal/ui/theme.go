package ui

import (
	"fmt"

	"github.com/charmbracelet/lipgloss"
)

// Falcon Visual Identity Palette
var (
	// Brand Colors
	ColorFakconBlue = lipgloss.Color("#00D2FF")
	ColorElectric   = lipgloss.Color("#38BDF8")
	ColorPurple     = lipgloss.Color("#818CF8")
	ColorAccent     = lipgloss.Color("#6366F1")
	ColorGreen      = lipgloss.Color("#10B981")
	ColorAmber      = lipgloss.Color("#F59E0B")
	ColorRed        = lipgloss.Color("#EF4444")
	ColorTeal       = lipgloss.Color("#06B6D4")
	ColorMuted      = lipgloss.Color("#64748B")
	ColorSubtle     = lipgloss.Color("#94A3B8")
	ColorDark       = lipgloss.Color("#0F172A")
	ColorDarkLight  = lipgloss.Color("#1E293B")
	ColorWhite      = lipgloss.Color("#F8FAFC")

	// Status Indicators (Zero Emojis Policy: [+] [-] [!] [*])
	IconCheck   = "[+]"
	IconCross   = "[-]"
	IconWarn    = "[!]"
	IconBolt    = "[*]"
	IconShield  = "[SEC]"
	IconTarget  = "[TGT]"
	IconLock    = "[AUTH]"
	IconArrow   = ">"
	IconDot     = "-"
	IconDiamond = "::"
	IconRadio   = "[RF]"

	// Base Typography Styles
	TitleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorFakconBlue)

	HeaderStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorElectric).
			MarginTop(1).
			MarginBottom(1)

	SubtleStyle = lipgloss.NewStyle().
			Foreground(ColorSubtle)

	MutedStyle = lipgloss.NewStyle().
			Foreground(ColorMuted)

	SuccessStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorGreen)

	WarningStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorAmber)

	ErrorStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorRed)

	InfoStyle = lipgloss.NewStyle().
			Foreground(ColorElectric)

	CodeStyle = lipgloss.NewStyle().
			Background(ColorDarkLight).
			Foreground(ColorElectric).
			Padding(0, 1)

	// Interactive Prompt Styles
	PromptPrefixStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(ColorAccent)

	PromptArrowStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(ColorFakconBlue)

	PromptBadgeStyle = lipgloss.NewStyle().
				Foreground(ColorSubtle).
				Background(ColorDarkLight).
				Padding(0, 1)

	// Box and Border Styles
	BoxStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(ColorAccent).
			Padding(0, 1)

	CardStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(ColorMuted).
			Padding(1, 2)
)

// Badge renders a colored badge string.
func Badge(text string, bg, fg lipgloss.Color) string {
	return lipgloss.NewStyle().
		Bold(true).
		Background(bg).
		Foreground(fg).
		Padding(0, 1).
		Render(text)
}

// BadgeScopeIn renders an IN-SCOPE badge.
func BadgeScopeIn() string {
	return Badge("AUTHORIZED", ColorGreen, ColorDark)
}

// BadgeScopeOut renders an OUT-OF-SCOPE badge.
func BadgeScopeOut() string {
	return Badge("EXCLUDED", ColorRed, ColorWhite)
}

// BadgeOT renders an OT/ICS indicator badge.
func BadgeOT(proto string) string {
	return Badge(proto, ColorTeal, ColorDark)
}

// BadgeInfra renders an infrastructure indicator badge.
func BadgeInfra(proto string) string {
	return Badge(proto, ColorAccent, ColorWhite)
}

// FormatSuccess renders a success message with an icon.
func FormatSuccess(msg string) string {
	return fmt.Sprintf("%s %s", SuccessStyle.Render(IconCheck), msg)
}

// FormatError renders an error message with an icon.
func FormatError(msg string) string {
	return fmt.Sprintf("%s %s", ErrorStyle.Render(IconCross), msg)
}

// FormatWarning renders a warning message with an icon.
func FormatWarning(msg string) string {
	return fmt.Sprintf("%s %s", WarningStyle.Render(IconWarn), msg)
}

// FormatInfo renders an informational message with an icon.
func FormatInfo(msg string) string {
	return fmt.Sprintf("%s %s", InfoStyle.Render(IconBolt), msg)
}
