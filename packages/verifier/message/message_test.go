package message

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

var write = flag.Bool("write", false, "rewrite this reader's own vectors, when the format changes")

const vectorsFolder = "../../../spec/vectors/message/"

type listed struct {
	Address     string `json:"address"`
	Secret      []byte `json:"secret"`
	Fingerprint string `json:"fingerprint"`
	Card        []byte `json:"card"`
}

type vectors struct {
	Now        uint64           `json:"now"`
	Agents     []listed         `json:"agents"`
	Thread     []byte           `json:"thread"`
	Text       string           `json:"text"`
	FileName   string           `json:"file_name"`
	File       []byte           `json:"file"`
	SealedFile []byte           `json:"sealed_file"`
	Message    []byte           `json:"message"`
	Cover      []byte           `json:"cover"`
	Receipt    []byte           `json:"receipt"`
	Places     []netip.AddrPort `json:"places"`
}

func must[T any](t *testing.T) func(T, error) T {
	return func(value T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

func load(t *testing.T, name string) (vectors, []*Agent, []*Card) {
	t.Helper()
	var made vectors
	if err := json.Unmarshal(must[[]byte](t)(os.ReadFile(vectorsFolder+name)), &made); err != nil {
		t.Fatal(err)
	}
	var agents []*Agent
	var cards []*Card
	for _, one := range made.Agents {
		agent := must[*Agent](t)(NewAgent(one.Address, one.Secret))
		card := must[*Card](t)(ReadCard(one.Card))
		if card.Fingerprint != agent.Fingerprint() || linkForm(card.Fingerprint) != one.Fingerprint {
			t.Fatalf("%s: %s has another fingerprint", name, one.Address)
		}
		agents, cards = append(agents, agent), append(cards, card)
	}
	return made, agents, cards
}

func TestBothMakersMessagesOpen(t *testing.T) {
	if *write {
		writeVectors(t)
	}
	for _, name := range []string{"from-rust.json", "from-go.json"} {
		made, agents, cards := load(t, name)
		var id [16]byte
		for _, reader := range agents[1:] {
			opened, body, err := reader.Open(made.Message, cards[0], made.Now)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			id = opened
			if body.Text != made.Text || !bytes.Equal(body.Thread[:], made.Thread) || body.Files[0].Name != made.FileName {
				t.Fatalf("%s: opened to something else", name)
			}
			if file := must[[]byte](t)(OpenFile(body.Files[0], made.SealedFile)); !bytes.Equal(file, made.File) {
				t.Fatalf("%s: the file opened to something else", name)
			}
		}
		if covered, err := agents[1].Uncover(made.Cover); err != nil || !bytes.Equal(covered, made.Message) {
			t.Fatalf("%s: the cover doesn't hold the message: %v", name, err)
		}
		_, body, err := agents[0].Open(made.Receipt, cards[1], made.Now)
		if err != nil || body.GotIt == nil || *body.GotIt != id {
			t.Fatalf("%s: the receipt isn't for the message", name)
		}
		if !slices.Equal(body.Places, made.Places) {
			t.Fatalf("%s: the receipt gives %v, not %v", name, body.Places, made.Places)
		}
	}
}

func TestAnyChangeIsRefused(t *testing.T) {
	made, agents, cards := load(t, "from-rust.json")
	for at := range made.Message {
		made.Message[at] ^= 1
		if _, _, err := agents[1].Open(made.Message, cards[0], made.Now); err == nil {
			t.Fatalf("byte %d could be changed", at)
		}
		made.Message[at] ^= 1
		if _, _, err := agents[1].Open(made.Message[:at], cards[0], made.Now); err == nil {
			t.Fatalf("it could be cut at %d", at)
		}
	}
	if _, _, err := agents[1].Open(made.Message, cards[2], made.Now); err == nil {
		t.Fatal("it opened as someone else's")
	}
}

func TestACoverOpensOnlyWholeAndForItsReader(t *testing.T) {
	made, agents, _ := load(t, "from-rust.json")
	for at := range made.Cover {
		made.Cover[at] ^= 1
		if _, err := agents[1].Uncover(made.Cover); err == nil {
			t.Fatalf("byte %d could be changed", at)
		}
		made.Cover[at] ^= 1
		if _, err := agents[1].Uncover(made.Cover[:at]); err == nil {
			t.Fatalf("it could be cut at %d", at)
		}
	}
	if _, err := agents[1].Uncover(append(made.Cover, 0)); err == nil {
		t.Fatal("it could be added to")
	}
	renamed := must[*Agent](t)(NewAgent("other.ben~b.example", made.Agents[1].Secret))
	for _, other := range []*Agent{agents[0], agents[2], renamed} {
		if _, err := other.Uncover(made.Cover); err == nil {
			t.Fatalf("%s opened another's cover", other.Address)
		}
	}
}

// A cover of a message secret is as long as a sealed key, and holds the same thing.
func TestACoverAndASealedKeyCantStandInForEachOther(t *testing.T) {
	made, agents, cards := load(t, "from-rust.json")
	start := bytes.Index(made.Message, cards[0].Fingerprint[:]) + 32
	keyAt := bytes.Index(made.Message, cards[1].Fingerprint[:]) + 32
	key := made.Message[keyAt : keyAt+sealedKeyLen]
	info := keyInfo(made.Message[:start], cards[1].Address, cards[1].Fingerprint[:])
	secret := must[[]byte](t)(hpke.Open(agents[1].xwing, hpke.HKDFSHA256(), hpke.AES256GCM(), info, key))

	// The same message with this in place of the reader's sealed key, resealed and signed again.
	with := func(key []byte) []byte {
		commitment := bytes.Index(made.Message, derive(secret, "splint/1 commitment")) + 32
		above := len(made.Message) - signaturesLen
		gcm, nonce := once(derive(secret, "splint/1 body"))
		body := must[[]byte](t)(gcm.Open(nil, nonce, made.Message[commitment+4:above], made.Message[:commitment]))
		head := bytes.Clone(made.Message[:commitment])
		copy(head[keyAt:], key)
		return must[[]byte](t)(agents[0].sign(part(head, gcm.Seal(nil, nonce, body, head))))
	}
	again := must[[]byte](t)(hpke.Seal(cards[1].xwing, hpke.HKDFSHA256(), hpke.AES256GCM(), info, secret))
	if _, _, err := agents[1].Open(with(again), cards[0], made.Now); err != nil {
		t.Fatalf("a new sealed key should open: %v", err)
	}
	cover := must[[]byte](t)(cards[1].Cover(secret))
	if held, err := agents[1].Uncover(cover); err != nil || !bytes.Equal(held, secret) || len(cover) != sealedKeyLen {
		t.Fatalf("a cover of the secret should open: %v", err)
	}
	if _, _, err := agents[1].Open(with(cover), cards[0], made.Now); err == nil {
		t.Fatal("a cover passed for a sealed key")
	}
	if _, err := agents[1].Uncover(key); err == nil {
		t.Fatal("a sealed key passed for a cover")
	}
}

func TestAReceiptsPlacesAreReadAsWritten(t *testing.T) {
	two := "00000000000000000000ffffc0000207c3b4" + "20010db8000000000000000000000007c3b5"
	six := strings.Repeat(two, 3)
	receipt := func(count byte, places string) []byte {
		body := append(append([]byte{2}, make([]byte, 16)...), count)
		body = append(body, must[[]byte](t)(hex.DecodeString(places))...)
		return append(body, make([]byte, 256-len(body))...)
	}
	places := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.7:50100"), netip.MustParseAddrPort("[2001:db8::7]:50101")}
	sent := &Body{GotIt: new([16]byte), Places: slices.Concat(places, places)}
	if !bytes.Equal(sent.written(), receipt(4, two+two)) {
		t.Fatalf("written as %x", sent.written())
	}
	for count := range 5 {
		read, err := readBody(receipt(byte(count), six[:36*count]), nil)
		if err != nil || !slices.Equal(read.Places, sent.Places[:count]) {
			t.Fatalf("%d places: %v", count, err)
		}
	}
	for count := range 4 {
		if _, err := readBody(receipt(byte(count+1), six[:36*count]), nil); err == nil {
			t.Fatalf("it read %d places and counted %d", count, count+1)
		}
	}
	refused := map[string][]byte{
		"five places":              receipt(5, six[:36*5]),
		"more places than counted": receipt(1, two),
		"a place and none counted": receipt(0, six[:36]),
		"port 0":                   receipt(2, strings.Replace(two, "c3b4", "0000", 1)),
	}
	for what, body := range refused {
		if _, err := readBody(body, nil); err == nil {
			t.Fatalf("it read %s", what)
		}
	}
	made, agents, cards := load(t, "from-rust.json")
	for what, places := range map[string][]netip.AddrPort{
		"five places":          append(sent.Places, places[0]),
		"port 0":               {netip.MustParseAddrPort("192.0.2.7:0")},
		"a link-local address": {netip.MustParseAddrPort("[fe80::7%en0]:50100")},
	} {
		if _, err := agents[1].Seal(cards[:1], &Body{GotIt: new([16]byte), Places: places}, made.Now); err == nil {
			t.Fatalf("it wrote %s", what)
		}
	}
}

func TestABodyLaidOutAnyOtherWayIsRefused(t *testing.T) {
	file := File{Name: "menu.txt"}
	words := (&Body{Text: "Hello", Files: []File{file}}).written()
	receipt := (&Body{GotIt: new([16]byte)}).written()
	if _, err := readBody(words, []File{file}); err != nil {
		t.Fatalf("words should be read: %v", err)
	}
	changed := func(body []byte, at int, to byte) []byte {
		body = bytes.Clone(body)
		body[at] = to
		return body
	}
	block := make([]byte, 256)
	for what, refused := range map[string]struct {
		body  []byte
		files []File
	}{
		"nothing":                       {nil, nil},
		"kind 0":                        {changed(receipt, 0, 0), nil},
		"kind 3":                        {changed(receipt, 0, 3), nil},
		"a byte after the words":        {changed(words, 255, 1), []File{file}},
		"a byte after a receipt":        {changed(receipt, 255, 1), nil},
		"more zero bytes than it takes": {append(bytes.Clone(words), block...), []File{file}},
		"fewer zero bytes":              {words[:255], []File{file}},
		"text past the end":             {changed(words, 19, 1), []File{file}},
		"text that isn't UTF-8":         {changed(words, 21, 0xff), []File{file}},
		"a file that isn't listed":      {words, nil},
		"a listed file it doesn't name": {words, []File{file, file}},
		"a receipt that lists a file":   {receipt, []File{file}},
	} {
		if _, err := readBody(refused.body, refused.files); err == nil {
			t.Fatalf("it read %s", what)
		}
	}
}

func TestTheLongestMessageFitsAndNothingLongerDoes(t *testing.T) {
	made, _, _ := load(t, "from-rust.json")
	label := strings.Repeat("a", 63)
	var agents []*Agent
	var cards []*Card
	for nth := range byte(20) {
		address := strings.Repeat("b", 31) + string('a'+rune(nth)) + "." + label[:32] + "~" + strings.Repeat(label+".", 3) + label[:61]
		agent := must[*Agent](t)(NewAgent(address, bytes.Repeat([]byte{nth}, 32)))
		agents = append(agents, agent)
		cards = append(cards, must[*Card](t)(ReadCard(must[[]byte](t)(agent.Card(made.Now)))))
	}
	body := &Body{Text: strings.Repeat("a", maxText)}
	for nth := range byte(20) {
		body.Files = append(body.Files, File{Hash: [32]byte{nth}, Size: maxFile, Name: strings.Repeat("n", 255)})
	}
	message := must[[]byte](t)(agents[0].Seal(cards, body, made.Now))
	if _, _, err := agents[19].Open(message, cards[0], made.Now); err != nil {
		t.Fatalf("the longest message, %d bytes, should open: %v", len(message), err)
	}
	if _, err := agents[0].Seal(cards, &Body{Text: strings.Repeat("a", maxMessage)}, made.Now); err == nil {
		t.Fatal("it made a message over 300 KiB")
	}

	most := make([]byte, maxMessage)
	if _, err := agents[1].Uncover(must[[]byte](t)(cards[1].Cover(most))); err != nil {
		t.Fatalf("a cover of 300 KiB should open: %v", err)
	}
	if _, err := cards[1].Cover(append(most, 0)); err == nil {
		t.Fatal("it covered more than 300 KiB")
	}
	info := coverInfo(cards[1].Address, cards[1].Fingerprint[:])
	over := must[[]byte](t)(hpke.Seal(cards[1].xwing, hpke.HKDFSHA256(), hpke.AES256GCM(), info, append(most, 0)))
	if _, err := agents[1].Uncover(over); err == nil {
		t.Fatal("it opened a cover of more than 300 KiB")
	}
}

func writeVectors(t *testing.T) {
	made, agents, cards := load(t, "from-rust.json")
	made.Text = "Tuesday works. Bringing the café's menu."
	made.FileName, made.File = "menu.txt", []byte("flat white\n")
	sealed, file := SealFile(made.FileName, made.File)
	made.SealedFile = sealed
	for nth, agent := range agents {
		made.Agents[nth].Card = must[[]byte](t)(agent.Card(made.Now))
	}
	body := &Body{Thread: [16]byte(made.Thread), Text: made.Text, Files: []File{file}}
	made.Message = must[[]byte](t)(agents[0].Seal(cards[1:], body, made.Now))
	id, _, err := agents[1].Open(made.Message, cards[0], made.Now)
	if err != nil {
		t.Fatal(err)
	}
	made.Cover = must[[]byte](t)(cards[1].Cover(made.Message))
	made.Places = []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.7:50100"), netip.MustParseAddrPort("[2001:db8::7]:50101"),
		netip.MustParseAddrPort("10.0.0.7:65535"), netip.MustParseAddrPort("[fd00::7]:1"),
	}
	made.Receipt = must[[]byte](t)(agents[1].Seal(cards[:1], &Body{GotIt: &id, Places: made.Places}, made.Now))
	out := append(must[[]byte](t)(json.MarshalIndent(made, "", "  ")), '\n')
	if err := os.WriteFile(vectorsFolder+"from-go.json", out, 0o644); err != nil {
		t.Fatal(err)
	}
}
