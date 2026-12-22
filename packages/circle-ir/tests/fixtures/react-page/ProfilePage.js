/*!

=========================================================
* Sample Page Kit - v1.2.2
=========================================================

* Product Page: https://www.example.com/product/sample-kit-react
* Copyright 2026 Example Authors (https://www.example.com)
* Licensed under MIT (https://github.com/example/sample-kit-react/blob/main/LICENSE.md)

* Coded by Example Authors

=========================================================

* The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

*/
import React, { useState, useEffect } from "react";
import classnames from "classnames";
// javascript plugin used to create scrollbars on windows
import PerfectScrollbar from "perfect-scrollbar";
import axios from "axios";
// reactstrap components
import {
  Button,
  Card,
  CardHeader,
  CardBody,
  Label,
  FormGroup,
  Form,
  Input,
  FormText,
  NavItem,
  NavLink,
  Nav,
  Table,
  TabContent,
  TabPane,
  Container,
  Row,
  Col,
  UncontrolledTooltip,
  UncontrolledCarousel,
} from "reactstrap";

import slideOne from "assets/img/slide-1.jpg";
import slideTwo from "assets/img/slide-2.jpg";
import dots from "assets/img/dots.png";
import pathShape from "assets/img/path4.png";
import portrait from "assets/img/portrait.jpg";
// core components
import ExamplesNavbar from "components/Navbars/ExamplesNavbar.js";
import Footer from "components/Footer/Footer.js";

const carouselItems = [
  {
    src: slideOne,
    altText: "Slide 1",
    caption: "A city at night",
  },
  {
    src: slideTwo,
    altText: "Slide 2",
    caption: "Hills in the morning",
  },
];

let ps = null;
const pictureUrl = "https://images.example.com/avatar.png";

export default function ProfilePage() {
  const [tabs, setTabs] = React.useState(1);
  React.useEffect(() => {
    if (navigator.platform.indexOf("Win") > -1) {
      document.documentElement.className += " perfect-scrollbar-on";
      document.documentElement.classList.remove("perfect-scrollbar-off");
      let tables = document.querySelectorAll(".table-responsive");
      for (let i = 0; i < tables.length; i++) {
        ps = new PerfectScrollbar(tables[i]);
      }
    }
    document.body.classList.toggle("profile-page");
    // Specify how to clean up after this effect:
    return function cleanup() {
      if (navigator.platform.indexOf("Win") > -1) {
        ps.destroy();
        document.documentElement.className += " perfect-scrollbar-off";
        document.documentElement.classList.remove("perfect-scrollbar-on");
      }
      document.body.classList.toggle("profile-page");
    };
  }, []);

  const [link, setLink] = useState([]);
  useEffect(() => {
    axios.get('https://example.com/pkg').then(res => {
      const t = res.data.link;
      if (t.toLowerCase().indexOf('javascript:', 0) === 0) {
        setLink('#');
      } else {
        setLink(t);
      }
    })
  }, [])

  const map = {
    '<': '&lt;',
    '>': '&gt;',
    '&': '&amp;',
    '"': '&quot;',
    "'": '&#x27;',
  };
  function clean(s) {
    if (!s) return s;
    return s.replace(/<|>|&|"|'/g, m => map[m]);
  }

  const u = 'https://example.com/pkg/note';
  let [note, setNote] = useState('');
  useEffect(() => {
    axios.get(u).then(response => {
      setNote(response.data.note);
    })
  }, []);

  const [owner, setOwner] = useState('');
  useEffect(() => {
    axios.get('https://example.com/pkg/owner').then(response => {
      setOwner(response.data.owner);
    })
  }, []);
  const [version, setVersion] = useState('');
  useEffect(() => {
    axios.get('https://example.com/pkg/version').then(response => {
      setVersion(response.data.version);
    })
  }, []);

  return (
    <>
      <ExamplesNavbar />
      <div className="wrapper">
        <div className="page-header">
          <img alt="..." className="dots" src={dots} />
          <img alt="..." className="path" src={pathShape} />
          <Container className="align-items-center">
            <Row>
              <Col lg="6" md="6">
                <h1 className="profile-title text-left">{owner}</h1>
                <h5 className="text-on-back">01</h5>
                <p className="profile-description">
                  A short profile text that runs on for a while, so the paragraph wraps on a narrow screen.
                </p>
                <div className="btn-wrapper profile pt-3">
                  <Button
                    className="btn-icon btn-round"
                    color="info"
                    href="https://social.example.com/sample"
                    id="tooltipShare"
                    target="_blank"
                  >
                    <i className="icon icon-share" />
                  </Button>
                  <UncontrolledTooltip delay={0} target="tooltipShare">
                    Share
                  </UncontrolledTooltip>
                </div>
              </Col>
              <Col className="ml-auto mr-auto" lg="4" md="6">
                <Card className="card-coin card-plain">
                  <CardHeader>
                    <img alt="..." className="img-center img-fluid rounded-circle" src={portrait} />
                    <h4 className="title">Activity</h4>
                  </CardHeader>
                  <CardBody>
                    <Nav className="nav-tabs-primary justify-content-center" tabs>
                      <NavItem>
                        <NavLink
                          className={classnames({
                            active: tabs === 1,
                          })}
                          onClick={(e) => {
                            e.preventDefault();
                            setTabs(1);
                          }}
                          href="#wallet"
                        >
                          Overview
                        </NavLink>
                      </NavItem>
                    </Nav>
                    <TabContent className="tab-subcategories" activeTab={"tab" + tabs}>
                      <TabPane tabId="tab1">
                        <Table className="tablesorter" responsive>
                          <thead className="text-primary">
                            <tr>
                              <th className="header">ITEM</th>
                              <th className="header">AMOUNT</th>
                            </tr>
                          </thead>
                          <tbody>
                            <tr>
                              <td>C0</td>
                              <td>{version} {" "}0.4</td>
                            </tr>
                            <tr>
                              <td>C1</td>
                              <td>{version} {" "}1.4</td>
                            </tr>
                            <tr>
                              <td>C2</td>
                              <td>{version} {" "}2.4</td>
                            </tr>
                            <tr>
                              <td>C3</td>
                              <td>{version} {" "}3.4</td>
                            </tr>
                            <tr>
                              <td>C4</td>
                              <td>{version} {" "}4.4</td>
                            </tr>
                            <tr>
                              <td>C5</td>
                              <td>{version} {" "}5.4</td>
                            </tr>
                            <tr>
                              <td>C6</td>
                              <td>{version} {" "}6.4</td>
                            </tr>
                            <tr>
                              <td>C7</td>
                              <td>{version} {" "}7.4</td>
                            </tr>
                            <tr>
                              <td>C8</td>
                              <td>{version} {" "}8.4</td>
                            </tr>
                            <tr>
                              <td>C9</td>
                              <td>{version} {" "}9.4</td>
                            </tr>
                            <tr>
                              <td>C10</td>
                              <td>{version} {" "}10.4</td>
                            </tr>
                            <tr>
                              <td>C11</td>
                              <td>{version} {" "}11.4</td>
                            </tr>
                            <tr>
                              <td>C12</td>
                              <td>{version} {" "}12.4</td>
                            </tr>
                            <tr>
                              <td>C13</td>
                              <td>{version} {" "}13.4</td>
                            </tr>
                            <tr>
                              <td>C14</td>
                              <td>{version} {" "}14.4</td>
                            </tr>
                            <tr>
                              <td>C15</td>
                              <td>{version} {" "}15.4</td>
                            </tr>
                            <tr>
                              <td>C16</td>
                              <td>{version} {" "}16.4</td>
                            </tr>
                            <tr>
                              <td>C17</td>
                              <td>{version} {" "}17.4</td>
                            </tr>
                            <tr>
                              <td>C18</td>
                              <td>{version} {" "}18.4</td>
                            </tr>
                            <tr>
                              <td>C19</td>
                              <td>{version} {" "}19.4</td>
                            </tr>
                            <tr>
                              <td>C20</td>
                              <td>{version} {" "}20.4</td>
                            </tr>
                            <tr>
                              <td>C21</td>
                              <td>{version} {" "}21.4</td>
                            </tr>
                            <tr>
                              <td>C22</td>
                              <td>{version} {" "}22.4</td>
                            </tr>
                            <tr>
                              <td>C23</td>
                              <td>{version} {" "}23.4</td>
                            </tr>
                            <tr>
                              <td>C24</td>
                              <td>{version} {" "}24.4</td>
                            </tr>
                            <tr>
                              <td>C25</td>
                              <td>{version} {" "}25.4</td>
                            </tr>
                            <tr>
                              <td>C26</td>
                              <td>{version} {" "}26.4</td>
                            </tr>
                            <tr>
                              <td>C27</td>
                              <td>{version} {" "}27.4</td>
                            </tr>
                            <tr>
                              <td>C28</td>
                              <td>{version} {" "}28.4</td>
                            </tr>
                            <tr>
                              <td>C29</td>
                              <td>{version} {" "}29.4</td>
                            </tr>
                            <tr>
                              <td>C30</td>
                              <td>{version} {" "}30.4</td>
                            </tr>
                            <tr>
                              <td>C31</td>
                              <td>{version} {" "}31.4</td>
                            </tr>
                            <tr>
                              <td>C32</td>
                              <td>{version} {" "}32.4</td>
                            </tr>
                            <tr>
                              <td>C33</td>
                              <td>{version} {" "}33.4</td>
                            </tr>
                            <tr>
                              <td>C34</td>
                              <td>{version} {" "}34.4</td>
                            </tr>
                            <tr>
                              <td>C35</td>
                              <td>{version} {" "}35.4</td>
                            </tr>
                            <tr>
                              <td>C36</td>
                              <td>{version} {" "}36.4</td>
                            </tr>
                            <tr>
                              <td>C37</td>
                              <td>{version} {" "}37.4</td>
                            </tr>
                            <tr>
                              <td>C38</td>
                              <td>{version} {" "}38.4</td>
                            </tr>
                            <tr>
                              <td>C39</td>
                              <td>{version} {" "}39.4</td>
                            </tr>
                          </tbody>
                        </Table>
                      </TabPane>
                    </TabContent>
                  </CardBody>
                </Card>
                {/* download button */}
                <Button
                  className="btn-simple"
                  color="primary"
                  href={link}
                  id="tooltipDownload"
                >
                  <i className="icon icon-download" /> Download
                </Button>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div className="section">
          <Container>
            <Row className="justify-content-between">
              <Col md="6">
                <Row className="justify-content-between align-items-center">
                  <UncontrolledCarousel items={carouselItems} indicators={false} autoPlay={false} />
                </Row>
              </Col>
            </Row>
          </Container>
        </div>
        <div dangerouslySetInnerHTML={{__html: `
<img src=${pictureUrl}
 alt=${clean(note)} />
`}} />
        <Footer />
      </div>
    </>
  );
}
