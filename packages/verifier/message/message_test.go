package message

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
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
	Now        uint64   `json:"now"`
	Agents     []listed `json:"agents"`
	Thread     []byte   `json:"thread"`
	Text       string   `json:"text"`
	FileName   string   `json:"file_name"`
	File       []byte   `json:"file"`
	SealedFile []byte   `json:"sealed_file"`
	Message    []byte   `json:"message"`
	Receipt    []byte   `json:"receipt"`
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
		if _, body, err := agents[0].Open(made.Receipt, cards[1], made.Now); err != nil || body.GotIt == nil || *body.GotIt != id {
			t.Fatalf("%s: the receipt isn't for the message", name)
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
	made.Receipt = must[[]byte](t)(agents[1].Seal(cards[:1], &Body{GotIt: &id}, made.Now))
	out := append(must[[]byte](t)(json.MarshalIndent(made, "", "  ")), '\n')
	if err := os.WriteFile(vectorsFolder+"from-go.json", out, 0o644); err != nil {
		t.Fatal(err)
	}
}
