package engine

// Примеры валидных/невалидных значений — из sdd-postcheck-algorithms.md.

import "testing"

func TestValidLuhn(t *testing.T) {
	valid := []string{"4242 4242 4242 4242", "4242424242424242"}
	invalid := []string{"4242 4242 4242 4243", "1234", "0000000000000000001111"}
	for _, s := range valid {
		if !ValidLuhn(s) {
			t.Errorf("ValidLuhn(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if ValidLuhn(s) {
			t.Errorf("ValidLuhn(%q) = true, want false", s)
		}
	}
}

func TestValidINN(t *testing.T) {
	valid := []string{"7707083893", "500100732259"} // 10 цифр (юрлицо) и 12 цифр (физлицо)
	invalid := []string{"7707083894", "1234567890", "500100732258", "123", "77070838930"}
	for _, s := range valid {
		if !ValidINN(s) {
			t.Errorf("ValidINN(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if ValidINN(s) {
			t.Errorf("ValidINN(%q) = true, want false", s)
		}
	}
}

func TestValidSNILS(t *testing.T) {
	valid := []string{"112-233-445 95", "11223344595"}
	invalid := []string{
		"111-111-111 11",
		"001-001-998 00", // номера <= 001-001-998 не проверяются — не находка
		"112-233-445 96",
		"12345",
	}
	for _, s := range valid {
		if !ValidSNILS(s) {
			t.Errorf("ValidSNILS(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if ValidSNILS(s) {
			t.Errorf("ValidSNILS(%q) = true, want false", s)
		}
	}
}

func TestValidIBAN(t *testing.T) {
	valid := []string{"DE89 3704 0044 0532 0130 00", "DE89370400440532013000"}
	invalid := []string{
		"DE00 3704 0044 0532 0130 00",
		"XX12",                   // слишком короткий
		"1289370400440532013000", // нет кода страны
		"DEXX370400440532013000", // буквы вместо контрольных цифр
	}
	for _, s := range valid {
		if !ValidIBAN(s) {
			t.Errorf("ValidIBAN(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if ValidIBAN(s) {
			t.Errorf("ValidIBAN(%q) = true, want false", s)
		}
	}
}

func TestPublicIPv4(t *testing.T) {
	public := []string{"8.8.8.8", "1.1.1.1", "93.184.216.34"}
	notPublic := []string{
		"10.0.0.1", "192.168.1.1", "172.16.0.1", // приватные
		"127.0.0.1",     // loopback
		"169.254.10.10", // link-local
		"0.0.0.0",       // unspecified
		"999.1.1.1",     // не IP
		"::1",           // не IPv4
	}
	for _, s := range public {
		if !PublicIPv4(s) {
			t.Errorf("PublicIPv4(%q) = false, want true", s)
		}
	}
	for _, s := range notPublic {
		if PublicIPv4(s) {
			t.Errorf("PublicIPv4(%q) = true, want false", s)
		}
	}
}

// Консервативные пороги для констант кода (замена skipInPrototype).
func TestConservativePostChecks(t *testing.T) {
	// 10-значный ИНН: checksum + профильное слово в контексте.
	if !innPC("7707083893", `INN_OK = "7707083893"`) {
		t.Error("валидный ИНН с контекстом должен проходить")
	}
	if innPC("7707083893", `RANDOM_ID = "7707083893"`) {
		t.Error("валидный по checksum 10-значный ИНН без контекста — шум, не находка")
	}
	// 12-значный ИНН: достаточно контрольной суммы.
	if !innPC("500100732259", `SOME_VALUE = "500100732259"`) {
		t.Error("12-значный ИНН проходит по одной контрольной сумме")
	}
	// СНИЛС: разделители или контекст.
	if !snilsPC("112-233-445 95", "ANY") {
		t.Error("СНИЛС с разделителями должен проходить")
	}
	if snilsPC("11223344595", "SOME_ID") {
		t.Error("голые 11 цифр без контекста — не находка")
	}
	if !snilsPC("11223344595", "SNILS_VALUE") {
		t.Error("голые 11 цифр с контекстом snils должны проходить")
	}
	// Паспорт: только при контекстных словах рядом.
	if passportPC("4510 123456", `BATCH = "4510 123456"`) {
		t.Error("серия+номер без контекста паспорта — не находка")
	}
	if !passportPC("4510 123456", `PASSPORT_EXAMPLE = "4510 123456"`) {
		t.Error("с контекстом passport должно проходить")
	}
	// Телефон: 10–15 цифр; голые цифры требуют контекста.
	if !phonePC("+7 916 123-45-67", "ANY") {
		t.Error("телефон с + и разделителями должен проходить")
	}
	if phonePC("89161234567", "ORDER_ID") {
		t.Error("голые цифры без телефонного контекста — не находка")
	}
	if !phonePC("89161234567", "PHONE_EXAMPLE") {
		t.Error("голые цифры с контекстом phone должны проходить")
	}
	if phonePC("+7 916 123-45", "PHONE") {
		t.Error("меньше 10 цифр — не телефон")
	}
}
