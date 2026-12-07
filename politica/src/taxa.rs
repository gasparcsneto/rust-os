//! O balde de fichas: quantos pedidos por segundo, com rajada.
//!
//! Cada pedido gasta uma ficha. O balde enche à razão de `por_segundo` e
//! guarda no máximo `rajada`. Um agente que pede devagar sempre acha ficha;
//! um que despeja pedidos gasta a rajada e passa a ser atendido na razão do
//! balde — o resto ouve `RATE_LIMIT`.
//!
//! O tempo vem de quem chama, em milissegundos: o balde não sabe de relógio,
//! e por isso os testes o conferem sem esperar.

use crate::arquivo::Taxa;

/// Um balde. As fichas são contadas em milésimos, para encher sem fração.
#[derive(Clone, Copy, Debug)]
pub struct Balde {
    taxa: Taxa,
    milifichas: u64,
    ultimo_ms: u64,
}

impl Balde {
    /// Um balde cheio.
    pub fn novo(taxa: Taxa, agora_ms: u64) -> Balde {
        Balde {
            taxa,
            milifichas: u64::from(taxa.rajada) * 1000,
            ultimo_ms: agora_ms,
        }
    }

    /// A taxa deste balde. Quem muda o papel de alguém troca o balde.
    pub fn taxa(&self) -> Taxa {
        self.taxa
    }

    /// Tenta gastar uma ficha. Verdadeiro se havia.
    pub fn tentar(&mut self, agora_ms: u64) -> bool {
        // Um relógio que anda para trás não devolve fichas.
        let passou = agora_ms.saturating_sub(self.ultimo_ms);
        self.ultimo_ms = self.ultimo_ms.max(agora_ms);
        let teto = u64::from(self.taxa.rajada) * 1000;
        self.milifichas = self
            .milifichas
            .saturating_add(passou.saturating_mul(u64::from(self.taxa.por_segundo)))
            .min(teto);
        if self.milifichas >= 1000 {
            self.milifichas -= 1000;
            true
        } else {
            false
        }
    }

    /// As milifichas em `agora_ms`, sem gastar nenhuma: as de antes e as que
    /// a taxa deu desde a última conta, até o teto da rajada.
    fn milifichas_em(&self, agora_ms: u64) -> u64 {
        let passou = agora_ms.saturating_sub(self.ultimo_ms);
        self.milifichas
            .saturating_add(passou.saturating_mul(u64::from(self.taxa.por_segundo)))
            .min(u64::from(self.taxa.rajada) * 1000)
    }

    /// As fichas inteiras do balde em `agora_ms`, sem gastar nenhuma.
    pub fn fichas(&self, agora_ms: u64) -> u64 {
        self.milifichas_em(agora_ms) / 1000
    }

    /// O balde está cheio em `agora_ms`: a rajada inteira — o mesmo que um
    /// balde novo teria. Trocar um balde cheio por um novo não dá nem tira
    /// ficha de ninguém.
    pub fn cheio(&self, agora_ms: u64) -> bool {
        self.milifichas_em(agora_ms) >= u64::from(self.taxa.rajada) * 1000
    }

    /// Troca a taxa em `agora_ms`, sem dar nem tirar o que o balde tem: as
    /// fichas até agora contam pela taxa de antes, a nova vale daqui em
    /// diante, e o que passar do teto da rajada nova sai. Para quem divide
    /// um ritmo entre quantos o usam, e o muda quando eles mudam.
    pub fn trocar_taxa(&mut self, taxa: Taxa, agora_ms: u64) {
        let fichas = self.milifichas_em(agora_ms);
        self.ultimo_ms = self.ultimo_ms.max(agora_ms);
        self.taxa = taxa;
        self.milifichas = fichas.min(u64::from(taxa.rajada) * 1000);
    }

    /// Quanto falta, em milissegundos, para a próxima ficha: zero se já há
    /// uma. É o `retry_after_ms` de uma recusa por taxa — quem esperar isso
    /// acha a ficha; quem repetir antes ouve a mesma recusa.
    pub fn espera_ms(&self, agora_ms: u64) -> u64 {
        let passou = agora_ms.saturating_sub(self.ultimo_ms);
        let teto = u64::from(self.taxa.rajada) * 1000;
        let fichas = self
            .milifichas
            .saturating_add(passou.saturating_mul(u64::from(self.taxa.por_segundo)))
            .min(teto);
        if fichas >= 1000 {
            return 0;
        }
        // O balde enche `por_segundo` milésimos de ficha por milissegundo.
        match u64::from(self.taxa.por_segundo) {
            0 => u64::MAX,
            por_ms => (1000 - fichas).div_ceil(por_ms),
        }
    }
}

/// Uma janela de apertos de mão: no máximo `quantos` a cada `janela_ms`,
/// contados a partir do primeiro aperto da janela.
#[derive(Clone, Copy, Debug, Default)]
pub struct Janela {
    inicio_ms: u64,
    contados: u32,
}

impl Janela {
    /// Uma janela vazia, para iniciar uma tabela estática.
    pub const NOVA: Janela = Janela {
        inicio_ms: 0,
        contados: 0,
    };

    /// Conta um aperto. Verdadeiro se ele cabe na janela.
    ///
    /// Uma janela vazia começa no aperto que ela conta, e não no zero do
    /// relógio. Antes, a primeira janela de uma tabela nova acabava no
    /// `janela_ms` do boot: contada pela primeira vez aos 59,6 s, uma janela
    /// de um minuto acabava aos 60 s, e a rajada que atravessava o minuto
    /// ganhava uma janela nova no meio — o sexto login seguido de um console
    /// entrava.
    pub fn contar(&mut self, limite: crate::arquivo::Apertos, agora_ms: u64) -> bool {
        if self.contados == 0 || agora_ms.saturating_sub(self.inicio_ms) >= limite.janela_ms {
            self.inicio_ms = agora_ms;
            self.contados = 0;
        }
        if self.contados >= limite.quantos {
            return false;
        }
        self.contados += 1;
        true
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::arquivo::Apertos;

    #[test]
    fn rajada_e_depois_a_razao() {
        let taxa = Taxa {
            por_segundo: 10,
            rajada: 5,
        };
        let mut b = Balde::novo(taxa, 0);
        for _ in 0..5 {
            assert!(b.tentar(0));
        }
        assert!(!b.tentar(0), "a rajada acabou");
        // Cem milissegundos a dez por segundo: uma ficha.
        assert!(b.tentar(100));
        assert!(!b.tentar(100));
        // Um segundo parado enche, mas não passa da rajada.
        for _ in 0..5 {
            assert!(b.tentar(10_000));
        }
        assert!(!b.tentar(10_000));
    }

    /// A espera que a recusa diz é a que basta: esperando-a, a ficha está
    /// lá; um milissegundo antes, não.
    #[test]
    fn a_espera_diz_quando_ha_ficha() {
        let taxa = Taxa {
            por_segundo: 10,
            rajada: 2,
        };
        let mut b = Balde::novo(taxa, 0);
        assert_eq!(b.espera_ms(0), 0);
        assert!(b.tentar(0) && b.tentar(0));
        assert!(!b.tentar(0));
        let espera = b.espera_ms(0);
        assert_eq!(espera, 100);
        assert_eq!(b.espera_ms(40), 60);
        assert!(!b.clone().tentar(espera - 1));
        assert!(b.tentar(espera));
        let parado = Balde::novo(
            Taxa {
                por_segundo: 0,
                rajada: 0,
            },
            0,
        );
        assert_eq!(parado.espera_ms(0), u64::MAX);
    }

    #[test]
    fn cheio_e_a_rajada_inteira() {
        let taxa = Taxa {
            por_segundo: 10,
            rajada: 2,
        };
        let mut b = Balde::novo(taxa, 0);
        assert!(b.cheio(0));
        assert_eq!(b.fichas(0), 2);
        assert!(b.tentar(0));
        assert!(!b.cheio(0));
        assert_eq!(b.fichas(0), 1);
        assert_eq!(b.fichas(99), 1, "a fracao nao conta");
        assert!(!b.cheio(99), "falta um centesimo de ficha");
        assert!(b.cheio(100));
    }

    #[test]
    fn trocar_a_taxa_nao_da_nem_tira_fichas() {
        let antes = Taxa {
            por_segundo: 10,
            rajada: 4,
        };
        let mut b = Balde::novo(antes, 0);
        for _ in 0..4 {
            assert!(b.tentar(0));
        }
        // Até 100 ms, pela taxa de antes: uma ficha. Depois, pela nova.
        let depois = Taxa {
            por_segundo: 1,
            rajada: 4,
        };
        b.trocar_taxa(depois, 100);
        assert!(b.tentar(100), "a ficha que a taxa de antes deu ficou");
        assert!(!b.tentar(100));
        assert_eq!(b.espera_ms(100), 1000, "daqui em diante, a nova");
        // A rajada menor corta o que passa dela.
        let mut cheio = Balde::novo(antes, 0);
        cheio.trocar_taxa(
            Taxa {
                por_segundo: 10,
                rajada: 1,
            },
            0,
        );
        assert!(cheio.tentar(0));
        assert!(!cheio.tentar(0));
        // O relógio para trás não enche.
        let mut b = Balde::novo(antes, 1000);
        assert!(b.tentar(1000));
        b.trocar_taxa(antes, 0);
        assert!(!b.cheio(0));
    }

    #[test]
    fn relogio_para_tras_nao_enche() {
        let mut b = Balde::novo(
            Taxa {
                por_segundo: 1000,
                rajada: 1,
            },
            1000,
        );
        assert!(b.tentar(1000));
        assert!(!b.tentar(0));
    }

    #[test]
    fn janela_de_apertos() {
        let limite = Apertos {
            quantos: 2,
            janela_ms: 1000,
        };
        let mut j = Janela::default();
        assert!(j.contar(limite, 0));
        assert!(j.contar(limite, 10));
        assert!(!j.contar(limite, 20));
        assert!(j.contar(limite, 1000));
    }

    #[test]
    fn a_janela_comeca_no_primeiro_aperto() {
        // A rajada de logins que atravessa o primeiro minuto do boot: a
        // janela é a dela, e não a que acabaria aos 60 s.
        let limite = Apertos {
            quantos: 5,
            janela_ms: 60_000,
        };
        let mut j = Janela::NOVA;
        for agora in [59_590, 60_020, 60_770, 61_190, 61_600] {
            assert!(j.contar(limite, agora));
        }
        assert!(!j.contar(limite, 62_100));
        assert!(!j.contar(limite, 119_589));
        assert!(j.contar(limite, 119_590));
    }
}
