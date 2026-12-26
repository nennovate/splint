// Package message reads and writes Splint's message format. It's written from docs/message-format.md
// alone, with only Go's standard library, to show that page is enough to build from.
package message

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxAge        = 30 * 24 * 60 * 60
	maxAhead      = 120
	mldsaKeyLen   = 1952
	xwingKeyLen   = 1216
	signaturesLen = 64 + 3309
	sealedKeyLen  = 1168
	maxAddress    = 319
	maxText       = 256 * 1024
	maxFile       = 25 * 1024 * 1024
	maxPlaces     = 4
	maxMessage    = 300 * 1024
	coverAdds     = 1120 + 16
)

var errRefused = errors.New("refused")

// Agent holds one agent's private keys.
type Agent struct {
	Address string
	ed25519 ed25519.PrivateKey
	mldsa   *mldsa.PrivateKey
	xwing   hpke.PrivateKey
}

// Card is an agent's public keys, once its signatures have checked.
type Card struct {
	Address     string
	Fingerprint [32]byte
	ed25519     ed25519.PublicKey
	mldsa       *mldsa.PublicKey
	xwing       hpke.PublicKey
}

// File is what a message says of one: its hash and size on the outside, and the rest inside.
type File struct {
	Hash [32]byte
	Size uint64
	Name string
	Key  [32]byte
}

// Body is words when GotIt is nil, and otherwise a receipt for that message. Places are where a
// receipt's sender can be reached straight.
type Body struct {
	Thread [16]byte
	Text   string
	Files  []File
	GotIt  *[16]byte
	Places []netip.AddrPort
}

func derive(secret []byte, label string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

func part(out, field []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(field))), field...)
}

func fingerprint(ed ed25519.PublicKey, ml *mldsa.PublicKey) [32]byte {
	return sha256.Sum256(append(append(part(nil, []byte("splint/1 agent")), ed...), ml.Bytes()...))
}

// NewAgent makes the agent whose 32-byte secret this is.
func NewAgent(address string, secret []byte) (*Agent, error) {
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), derive(secret, "splint/1 ml-dsa-65"))
	if err != nil {
		return nil, err
	}
	xwing, err := hpke.MLKEM768X25519().NewPrivateKey(derive(secret, "splint/1 x-wing"))
	if err != nil {
		return nil, err
	}
	return &Agent{address, ed25519.NewKeyFromSeed(derive(secret, "splint/1 ed25519")), ml, xwing}, nil
}

// Fingerprint names the agent's signing keys.
func (a *Agent) Fingerprint() [32]byte {
	return fingerprint(a.ed25519.Public().(ed25519.PublicKey), a.mldsa.PublicKey())
}

func (a *Agent) sign(above []byte) ([]byte, error) {
	second, err := a.mldsa.Sign(rand.Reader, above, nil)
	if err != nil {
		return nil, err
	}
	return append(append(above, ed25519.Sign(a.ed25519, above)...), second...), nil
}

// Card is what the agent's host lists for it.
func (a *Agent) Card(now uint64) ([]byte, error) {
	out := part(part(nil, []byte("splint/1 card")), []byte(a.Address))
	out = binary.BigEndian.AppendUint64(out, now)
	out = append(out, a.ed25519.Public().(ed25519.PublicKey)...)
	out = append(out, a.mldsa.PublicKey().Bytes()...)
	return a.sign(append(out, a.xwing.PublicKey().Bytes()...))
}

func (c *Card) signed(above, signatures []byte) bool {
	return ed25519.Verify(c.ed25519, above, signatures[:64]) && mldsa.Verify(c.mldsa, above, signatures[64:], nil) == nil
}

// reader takes fields off the front. After the first that isn't there, every other is empty.
type reader struct {
	whole []byte
	at    int
	bad   bool
}

func (r *reader) take(length int) []byte {
	if r.bad || length < 0 || length > len(r.whole)-r.at {
		r.bad = true
		return nil
	}
	r.at += length
	return r.whole[r.at-length : r.at]
}

func (r *reader) number(length int) uint64 {
	var padded [8]byte
	copy(padded[8-length:], r.take(length))
	return binary.BigEndian.Uint64(padded[:])
}

func (r *reader) part(most int) []byte {
	length := r.number(4)
	if length > uint64(most) {
		r.bad = true
		return nil
	}
	return r.take(int(length))
}

func (r *reader) address() string {
	address := string(r.part(maxAddress))
	r.bad = r.bad || !isAddress(address)
	return address
}

func (r *reader) title(title string) {
	r.bad = r.bad || string(r.part(len(title))) != title
}

func isLabel(text string, most int) bool {
	return text != "" && len(text) <= most && text[0] != '-' && text[len(text)-1] != '-' &&
		strings.Trim(text, "abcdefghijklmnopqrstuvwxyz0123456789-") == "" &&
		!strings.ContainsFunc(text, func(c rune) bool { return c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') })
}

func isAddress(text string) bool {
	name, domain, _ := strings.Cut(text, "~")
	agent, person, _ := strings.Cut(name, ".")
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if !isLabel(label, 63) {
			return false
		}
	}
	return isLabel(agent, 32) && isLabel(person, 32) && len(domain) <= 253 && len(labels) > 1 &&
		strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz")
}

func isSafeName(name string) bool {
	return name != "" && len(name) <= 255 && utf8.ValidString(name) && name[0] != '.' &&
		!strings.ContainsFunc(name, func(c rune) bool {
			return c == '/' || c == '\\' || unicode.IsControl(c) || c == 0x061c || c == 0xfeff ||
				c >= 0x200b && c <= 0x200f || c >= 0x2028 && c <= 0x202e || c >= 0x2060 && c <= 0x206f
		})
}

// ReadCard reads a card whose signatures check.
func ReadCard(card []byte) (*Card, error) {
	r := &reader{whole: card}
	r.title("splint/1 card")
	read := &Card{Address: r.address()}
	r.take(8)
	read.ed25519 = r.take(32)
	ml, xwing := r.take(mldsaKeyLen), r.take(xwingKeyLen)
	above := card[:r.at]
	signatures := r.take(signaturesLen)
	if r.bad || r.at != len(card) {
		return nil, errRefused
	}
	var err error
	if read.mldsa, err = mldsa.NewPublicKey(mldsa.MLDSA65(), ml); err != nil {
		return nil, err
	}
	if read.xwing, err = hpke.MLKEM768X25519().NewPublicKey(xwing); err != nil {
		return nil, err
	}
	if !read.signed(above, signatures) {
		return nil, errRefused
	}
	read.Fingerprint = fingerprint(read.ed25519, read.mldsa)
	return read, nil
}

func once(key []byte) (cipher.AEAD, []byte) {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm, make([]byte, gcm.NonceSize())
}

func keyInfo(start []byte, address string, print []byte) []byte {
	info := append(part(nil, []byte("splint/1 key")), start...)
	return append(part(info, []byte(address)), print...)
}

func (b *Body) written() []byte {
	var out []byte
	if b.GotIt != nil {
		out = append(append([]byte{2}, b.GotIt[:]...), byte(len(b.Places)))
		for _, place := range b.Places {
			address := place.Addr().As16()
			out = binary.BigEndian.AppendUint16(append(out, address[:]...), place.Port())
		}
	} else {
		out = part(append([]byte{1}, b.Thread[:]...), []byte(b.Text))
		for _, file := range b.Files {
			out = append(part(out, []byte(file.Name)), file.Key[:]...)
		}
	}
	return append(out, make([]byte, (256-len(out)%256)%256)...)
}

// Seal is a message with this body to these agents.
func (a *Agent) Seal(to []*Card, body *Body, now uint64) ([]byte, error) {
	if len(body.Places) > maxPlaces {
		return nil, errRefused
	}
	for _, place := range body.Places {
		if place.Port() == 0 || place.Addr().IsLinkLocalUnicast() {
			return nil, errRefused
		}
	}
	print := a.Fingerprint()
	var id [16]byte
	secret := make([]byte, 32)
	rand.Read(id[:])
	rand.Read(secret)
	out := append(part(nil, []byte("splint/1 message")), id[:]...)
	out = append(part(binary.BigEndian.AppendUint64(out, now), []byte(a.Address)), print[:]...)
	start := bytes.Clone(out)
	out = append(out, byte(len(to)))
	for _, card := range to {
		info := keyInfo(start, card.Address, card.Fingerprint[:])
		sealed, err := hpke.Seal(card.xwing, hpke.HKDFSHA256(), hpke.AES256GCM(), info, secret)
		if err != nil {
			return nil, err
		}
		out = append(append(part(out, []byte(card.Address)), card.Fingerprint[:]...), sealed...)
	}
	out = append(out, byte(len(body.Files)))
	for _, file := range body.Files {
		out = binary.BigEndian.AppendUint64(append(out, file.Hash[:]...), file.Size)
	}
	out = append(out, derive(secret, "splint/1 commitment")...)
	gcm, nonce := once(derive(secret, "splint/1 body"))
	out = part(out, gcm.Seal(nil, nonce, body.written(), out))
	if len(out)+signaturesLen > maxMessage {
		return nil, errRefused
	}
	return a.sign(out)
}

// Open reads a message from the agent whose card this is, and gives its ID and what it says.
func (a *Agent) Open(message []byte, from *Card, now uint64) ([16]byte, *Body, error) {
	r := &reader{whole: message, bad: len(message) > maxMessage}
	r.title("splint/1 message")
	var id [16]byte
	copy(id[:], r.take(16))
	sent, sender, senderPrint := r.number(8), r.address(), r.take(32)
	start := message[:r.at]
	mine := a.Fingerprint()
	var sealed []byte
	seen := map[string]bool{}
	count := int(r.number(1))
	for range count {
		address, print, key := r.address(), r.take(32), r.take(sealedKeyLen)
		r.bad = r.bad || seen[address]
		seen[address] = true
		if address == a.Address && bytes.Equal(print, mine[:]) {
			sealed = key
		}
	}
	files := make([]File, r.number(1))
	r.bad = r.bad || len(files) > 20
	listed := map[[32]byte]bool{}
	for nth := range files {
		copy(files[nth].Hash[:], r.take(32))
		files[nth].Size = r.number(8)
		r.bad = r.bad || files[nth].Size > maxFile || listed[files[nth].Hash]
		listed[files[nth].Hash] = true
	}
	commitment := r.take(32)
	head := message[:r.at]
	body := r.part(len(message))
	above := message[:r.at]
	signatures := r.take(signaturesLen)
	if r.bad || r.at != len(message) || count < 1 || count > 20 || sent+maxAge < now || sent > now+maxAhead ||
		sender != from.Address || !bytes.Equal(senderPrint, from.Fingerprint[:]) || !from.signed(above, signatures) ||
		sealed == nil {
		return id, nil, errRefused
	}
	secret, err := hpke.Open(a.xwing, hpke.HKDFSHA256(), hpke.AES256GCM(), keyInfo(start, a.Address, mine[:]), sealed)
	if err != nil {
		return id, nil, err
	}
	if !hmac.Equal(derive(secret, "splint/1 commitment"), commitment) {
		return id, nil, errRefused
	}
	gcm, nonce := once(derive(secret, "splint/1 body"))
	opened, err := gcm.Open(nil, nonce, body, head)
	if err != nil {
		return id, nil, err
	}
	read, err := readBody(opened, files)
	return id, read, err
}

func readBody(body []byte, files []File) (*Body, error) {
	r := &reader{whole: body}
	read := &Body{}
	switch r.number(1) {
	case 1:
		copy(read.Thread[:], r.take(16))
		read.Text = string(r.part(maxText))
		r.bad = r.bad || !utf8.ValidString(read.Text)
		for _, file := range files {
			file.Name = string(r.part(255))
			copy(file.Key[:], r.take(32))
			r.bad = r.bad || !isSafeName(file.Name)
			read.Files = append(read.Files, file)
		}
	case 2:
		read.GotIt = new([16]byte)
		copy(read.GotIt[:], r.take(16))
		count := r.number(1)
		r.bad = r.bad || len(files) > 0 || count > maxPlaces
		for range count {
			var address [16]byte
			copy(address[:], r.take(16))
			port := uint16(r.number(2))
			r.bad = r.bad || port == 0
			read.Places = append(read.Places, netip.AddrPortFrom(netip.AddrFrom16(address).Unmap(), port))
		}
	default:
		return nil, errRefused
	}
	padding := body[r.at:]
	if r.bad || len(body)%256 != 0 || len(padding) > 255 || len(bytes.Trim(padding, "\x00")) != 0 {
		return nil, errRefused
	}
	return read, nil
}

func coverInfo(address string, print []byte) []byte {
	return append(part(part(nil, []byte("splint/1 direct")), []byte(address)), print...)
}

// Cover is a whole message sealed once more to this agent, so the network sees nothing of who it's
// from or for.
func (c *Card) Cover(message []byte) ([]byte, error) {
	if len(message) > maxMessage {
		return nil, errRefused
	}
	return hpke.Seal(c.xwing, hpke.HKDFSHA256(), hpke.AES256GCM(), coverInfo(c.Address, c.Fingerprint[:]), message)
}

// Uncover is what a cover to this agent holds. Anyone can make a cover, so that still has to Open.
func (a *Agent) Uncover(cover []byte) ([]byte, error) {
	if len(cover) > maxMessage+coverAdds {
		return nil, errRefused
	}
	mine := a.Fingerprint()
	return hpke.Open(a.xwing, hpke.HKDFSHA256(), hpke.AES256GCM(), coverInfo(a.Address, mine[:]), cover)
}

// SealFile is the bytes to store, and what the message says of them.
func SealFile(name string, contents []byte) ([]byte, File) {
	file := File{Name: name, Size: uint64(len(contents))}
	rand.Read(file.Key[:])
	gcm, nonce := once(file.Key[:])
	sealed := gcm.Seal(nil, nonce, contents, []byte("splint/1 file"))
	file.Hash = sha256.Sum256(sealed)
	return sealed, file
}

// OpenFile is the file a message named, from the bytes a host gave.
func OpenFile(file File, sealed []byte) ([]byte, error) {
	if sha256.Sum256(sealed) != file.Hash {
		return nil, errRefused
	}
	gcm, nonce := once(file.Key[:])
	opened, err := gcm.Open(nil, nonce, sealed, []byte("splint/1 file"))
	if err != nil || uint64(len(opened)) != file.Size {
		return nil, errRefused
	}
	return opened, nil
}

func linkForm(print [32]byte) string { return base64.RawURLEncoding.EncodeToString(print[:]) }
