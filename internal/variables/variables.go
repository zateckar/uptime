// Package variables resolves workspace templates within the consumer's transaction.
package variables

import (
	"database/sql"
	"errors"
	"fmt"
	"monitor/internal/secret"
	"regexp"
	"strings"
	"unicode/utf8"
)

type Variable struct {
	ID, Workspace                   int64
	Name, Description, Value, Rules string
	Secret                          bool
	Uses                            int
}
type Use struct {
	Kind string
	ID   int64
}
type Problem string

func (p Problem) Error() string { return string(p) }

var nameRE = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,63}$")
var token = regexp.MustCompile("[{][{]([A-Za-z_][A-Za-z0-9_]{0,63})[}][}]")

func Has(s string) bool        { return token.MatchString(s) }
func Ref(name string) string   { return "{{" + name + "}}" }
func (v Variable) row() string { return fmt.Sprintf("%d/%d/%t", v.Workspace, v.ID, v.Secret) }
func (v Variable) Check() error {
	if !nameRE.MatchString(v.Name) {
		return Problem("Use a name of up to 64 letters, digits or underscores, starting with a letter or underscore.")
	}
	if len(v.Description) > 300 || len(v.Rules) > 2000 {
		return Problem("Use up to 300 bytes for the description and 2,000 for destinations.")
	}
	if !v.Secret {
		return nil
	}
	_, err := parseRules(v.Rules)
	return err
}

const columns = "id,workspace_id,name,description,secret,rules"

func (v *Variable) scan(row interface{ Scan(...any) error }, box *secret.Box) error {
	var enc []byte
	if err := row.Scan(&v.ID, &v.Workspace, &v.Name, &v.Description, &v.Secret, &v.Rules, &enc, &v.Uses); err != nil {
		return err
	}
	if enc != nil {
		p, err := box.Open("variable", v.row(), enc)
		if err != nil {
			return err
		}
		v.Value = string(p)
	}
	return nil
}
func List(tx *sql.Tx, box *secret.Box, ws int64) ([]Variable, error) {
	rows, err := tx.Query("SELECT "+columns+",CASE WHEN secret=0 THEN value END,(SELECT count(*) FROM variable_refs WHERE variable_id=variables.id) FROM variables WHERE workspace_id=? ORDER BY name", ws)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var vs []Variable
	for rows.Next() {
		var v Variable
		if err := v.scan(rows, box); err != nil {
			return nil, err
		}
		vs = append(vs, v)
	}
	return vs, rows.Err()
}
func Get(tx *sql.Tx, box *secret.Box, ws, id int64, reveal bool) (Variable, error) {
	var v Variable
	err := v.scan(tx.QueryRow("SELECT "+columns+",CASE WHEN secret=0 OR ? THEN value END,0 FROM variables WHERE workspace_id=? AND id=?", reveal, ws, id), box)
	return v, err
}
func Uses(tx *sql.Tx, id int64) ([]Use, error) {
	rows, err := tx.Query("SELECT kind,item FROM variable_refs WHERE variable_id=?", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Use
	for rows.Next() {
		var u Use
		if err := rows.Scan(&u.Kind, &u.ID); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Save keeps an existing secret on blank input. It never converts an existing
// encrypted secret into a readable variable.
func Save(tx *sql.Tx, box *secret.Box, v *Variable, old Variable) error {
	if !v.Secret {
		v.Rules = ""
	} else if v.Rules != old.Rules {
		v.Rules = newRules(v.Rules)
	}
	if err := v.Check(); err != nil {
		return err
	}
	if old.Secret {
		if !v.Secret {
			return Problem("A secret cannot be changed to a text variable.")
		}
		if v.Value == "" {
			if old.Rules != v.Rules {
				return Problem("Enter a replacement value to change the allowed destinations.")
			}
			v.Value = old.Value
		}
	}
	if v.Value == "" || len(v.Value) > 16384 || !utf8.ValidString(v.Value) || strings.ContainsRune(v.Value, 0) {
		return Problem("Enter a UTF-8 value of up to 16 KiB.")
	}
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM variables WHERE workspace_id=? AND name=? AND id<>?)", v.Workspace, v.Name, v.ID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return Problem("This name is already in use.")
	}
	if v.ID == 0 {
		res, err := tx.Exec("INSERT INTO variables(workspace_id,name,description,secret,rules,value) VALUES(?,?,?,?,?,X'')", v.Workspace, v.Name, v.Description, v.Secret, v.Rules)
		if err != nil {
			return err
		}
		v.ID, _ = res.LastInsertId()
	}
	_, err := tx.Exec("UPDATE variables SET name=?,description=?,secret=?,rules=?,value=? WHERE id=? AND workspace_id=?", v.Name, v.Description, v.Secret, v.Rules, box.Seal("variable", v.row(), []byte(v.Value)), v.ID, v.Workspace)
	return err
}

// Set loads only the variables referenced by one monitor or alert channel.
type Set struct {
	Tx        *sql.Tx
	Box       *secret.Box
	Workspace int64
	Used      map[string]Variable
	Secrets   []string
}

func (s *Set) Expand(text string, limit int, format func(Variable, string) (string, error)) (string, error) {
	var b strings.Builder
	start := 0
	for _, m := range token.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		v, ok := s.Used[name]
		if !ok {
			err := v.scan(s.Tx.QueryRow("SELECT "+columns+",value,0 FROM variables WHERE workspace_id=? AND name=?", s.Workspace, name), s.Box)
			if errors.Is(err, sql.ErrNoRows) {
				return "", Problem("Unknown variable " + name + ".")
			}
			if err != nil {
				return "", err
			}
			if s.Used == nil {
				s.Used = map[string]Variable{}
			}
			s.Used[name] = v
			if v.Secret {
				s.Secrets = append(s.Secrets, v.Rules)
			}
		}
		b.WriteString(text[start:m[0]])
		val := v.Value
		if format != nil {
			var err error
			val, err = format(v, b.String())
			if err != nil {
				return "", err
			}
		}
		b.WriteString(val)
		if b.Len() > limit {
			return "", Problem("A field is too long after variable substitution.")
		}
		start = m[1]
	}
	b.WriteString(text[start:])
	if b.Len() > limit {
		return "", Problem("A field is too long after variable substitution.")
	}
	return b.String(), nil
}
func (s *Set) Bind(kind string, id int64) error {
	if _, err := s.Tx.Exec("DELETE FROM variable_refs WHERE kind=? AND item=?", kind, id); err != nil {
		return err
	}
	for _, v := range s.Used {
		if _, err := s.Tx.Exec("INSERT INTO variable_refs VALUES(?,?,?)", v.ID, kind, id); err != nil {
			return err
		}
	}
	return nil
}
