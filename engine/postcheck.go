// Post-check валидации для L3 (SDD-ENG-8).
// Референс: sdd-postcheck-algorithms.md (ИНН — Приказ ФНС № ММВ-7-6/435@,
// СНИЛС — методика ПФР, Луна — ISO/IEC 7812-1 Annex B, IBAN — ISO 13616-1 + MOD 97-10).
//
// Сигнатура проверки: (match, context) — context это окружение совпадения
// (для константы — symbol + expression), по нему консервативные проверки
// отсекают случайные числа без профильных слов рядом.
package engine

import (
	"net"
	"regexp"
	"strings"
	"unicode"

	"github.com/SimpleBU/SensitiveDataGoLib/rules"
)

func digitsOf(s string) []int {
	var d []int
	for _, c := range s {
		if unicode.IsDigit(c) {
			d = append(d, int(c-'0'))
		}
	}
	return d
}

// ValidLuhn — ISO/IEC 7812-1 Annex B.
func ValidLuhn(s string) bool {
	d := digitsOf(s)
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	total := 0
	for i := 0; i < len(d); i++ {
		x := d[len(d)-1-i]
		if i%2 == 1 {
			x *= 2
			if x > 9 {
				x -= 9
			}
		}
		total += x
	}
	return total%10 == 0
}

// ValidINN — контрольные цифры ИНН: 10 цифр (юрлицо) и 12 цифр (физлицо).
func ValidINN(s string) bool {
	d := digitsOf(s)
	control := func(dd []int, w []int) int {
		sum := 0
		for i, x := range dd {
			sum += x * w[i]
		}
		return sum % 11 % 10
	}
	switch len(d) {
	case 10:
		return d[9] == control(d[:9], []int{2, 4, 10, 3, 5, 9, 4, 6, 8})
	case 12:
		n11 := control(d[:10], []int{7, 2, 4, 10, 3, 5, 9, 4, 6, 8})
		n12 := control(d[:11], []int{3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8})
		return d[10] == n11 && d[11] == n12
	}
	return false
}

// ValidSNILS — методика ПФР; номера <= 001-001-998 не проверяются
// (для DLP считаем их не-находкой).
func ValidSNILS(s string) bool {
	d := digitsOf(s)
	if len(d) != 11 {
		return false
	}
	num := 0
	for _, x := range d[:9] {
		num = num*10 + x
	}
	if num <= 1001998 {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += d[i] * (9 - i)
	}
	expected := sum
	if sum >= 100 {
		if sum == 100 || sum == 101 {
			expected = 0
		} else {
			expected = sum % 101
			if expected == 100 || expected == 101 {
				expected = 0
			}
		}
	}
	return d[9]*10+d[10] == expected
}

// ValidIBAN — ISO 13616-1: 2 буквы страны + 2 контрольные цифры + BBAN,
// контроль по ISO/IEC 7064 MOD 97-10.
func ValidIBAN(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	for i := 0; i < 2; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	if s[2] < '0' || s[2] > '9' || s[3] < '0' || s[3] > '9' {
		return false
	}
	rearranged := s[4:] + s[:4]
	rem := 0 // mod 97 инкрементально, без big int
	for _, c := range rearranged {
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// PublicIPv4 — исключаем приватные/loopback/link-local диапазоны.
func PublicIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || ip.To4() == nil {
		return false
	}
	return !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())
}

// ---------------------------------------------------------------------------
// Привязка проверок к правилам.

// postCheckFunc — программная валидация кандидата: match — совпавший фрагмент,
// context — его окружение (symbol + expression константы, jsonPath сэмпла).
type postCheckFunc func(match, context string) bool

var (
	// границы «слова» вручную: \b не отделяет inn в INN_OK (подчёркивание — словесный символ)
	innContextRe      = regexp.MustCompile(`(?i)(инн|(^|[^a-z0-9])inn([^a-z0-9]|$)|tax[_-]?id|(^|[^a-z0-9])tin([^a-z0-9]|$))`)
	snilsContextRe    = regexp.MustCompile(`(?i)(снилс|snils|pension)`)
	passportContextRe = regexp.MustCompile(`(?i)(паспорт|passport|серия|series)`)
	phoneContextRe    = regexp.MustCompile(`(?i)(phone|тел|mobile|msisdn|fax)`)
	separatorsRe      = regexp.MustCompile(`[-\s()+.]`)
)

func luhnPC(m, _ string) bool { return ValidLuhn(m) }
func ibanPC(m, _ string) bool { return ValidIBAN(m) }
func ipPC(m, _ string) bool   { return PublicIPv4(m) }

// innPC — консервативный порог для констант кода: контрольная сумма
// 10-значного ИНН совпадает у ~10% случайных чисел, поэтому 10 цифр
// дополнительно требуют профильного слова в контексте; 12 цифр (~1% ложных)
// проходят по одной контрольной сумме.
func innPC(m, ctx string) bool {
	if !ValidINN(m) {
		return false
	}
	if len(digitsOf(m)) == 12 {
		return true
	}
	return innContextRe.MatchString(ctx)
}

// snilsPC — контрольная сумма + разделители в номере или профильное слово
// рядом, чтобы не шуметь на случайных 11-значных числах.
func snilsPC(m, ctx string) bool {
	if !ValidSNILS(m) {
		return false
	}
	return separatorsRe.MatchString(m) || snilsContextRe.MatchString(ctx)
}

// passportPC — серия+номер паспорта без контекстных слов рядом не считается находкой.
func passportPC(_, ctx string) bool { return passportContextRe.MatchString(ctx) }

// phonePC — 10–15 цифр; строка из «голых» цифр без + и разделителей
// требует профильного слова в контексте (иначе это чаще id/timestamp).
func phonePC(m, ctx string) bool {
	n := len(digitsOf(m))
	if n < 10 || n > 15 {
		return false
	}
	if strings.ContainsAny(m, "+-(). ") {
		return true
	}
	return phoneContextRe.MatchString(ctx)
}

// postCheckByRuleID — привязка проверок к известным id продакшен-правил.
var postCheckByRuleID = map[string]postCheckFunc{
	"val.card_pan":    luhnPC,
	"val.ru_inn":      innPC,
	"val.ru_snils":    snilsPC,
	"val.iban":        ibanPC,
	"val.ipv4":        ipPC,
	"val.phone.intl":  phonePC,
	"val.ru_passport": passportPC,
}

// postCheckKeywords — распознавание проверки по тексту поля post_check
// (в YAML это свободный текст: «алгоритм Луна», «контрольные цифры ИНН»…).
var postCheckKeywords = []struct {
	re *regexp.Regexp
	fn postCheckFunc
}{
	{regexp.MustCompile(`(?i)(luhn|луна)`), luhnPC},
	{regexp.MustCompile(`(?i)(инн|\binn\b)`), innPC},
	{regexp.MustCompile(`(?i)(снилс|snils)`), snilsPC},
	{regexp.MustCompile(`(?i)iban`), ibanPC},
	{regexp.MustCompile(`(?i)(паспорт|passport)`), passportPC},
	{regexp.MustCompile(`(?i)(phone|телефон|цифр)`), phonePC},
	{regexp.MustCompile(`(?i)(ipv4|\bip\b|private)`), ipPC},
}

// resolvePostCheck возвращает проверку правила.
// ok=false — post_check объявлен, но не реализован: правило не должно
// создавать находки (валидация обязательна), факт попадает в Diagnostics.
func resolvePostCheck(r *rules.Rule) (fn postCheckFunc, ok bool) {
	if f, found := postCheckByRuleID[r.ID]; found {
		return f, true
	}
	if r.PostCheck == "" {
		return nil, true
	}
	for _, kw := range postCheckKeywords {
		if kw.re.MatchString(r.PostCheck) {
			return kw.fn, true
		}
	}
	return nil, false
}
